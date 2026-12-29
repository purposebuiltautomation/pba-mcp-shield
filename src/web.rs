use crate::audit_manifest::{
    audit_manifest_input, parse_manifest_value, sample_hardened_pba_manifest,
    sample_vulnerable_manifest,
};
use crate::corpus::{load_embedded_corpus, RedTeamCorpus};
use crate::live_scan::{run_live_scan, LiveScanOptions};
use crate::receipt::{generate_receipt, to_sarif_json};
use crate::ssrf::{extract_normalized_host, DEFAULT_TIMEOUT_SECS};
use anyhow::{bail, Result};
use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Request, State};
use axum::http::header::{
    HeaderName, HeaderValue, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, REFERRER_POLICY,
    X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::{Extensions, HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use rand::RngCore;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;

pub const AUDIT_BODY_LIMIT_BYTES: usize = 256 * 1024; // 256 KiB
pub const SCAN_BODY_LIMIT_BYTES: usize = 16 * 1024; // 16 KiB
pub const MCP_BODY_LIMIT_BYTES: usize = 256 * 1024; // 256 KiB
pub const SCAN_RATE_LIMIT_PER_MIN: usize = 10;
pub const GLOBAL_SCAN_RATE_LIMIT_PER_MIN: usize = 60;
pub const PER_TARGET_HOST_SCAN_LIMIT_PER_MIN: usize = 4;
pub const DEFAULT_MAX_CONCURRENT_SCANS: usize = 6;
pub const AUDIT_RATE_LIMIT_PER_MIN: usize = 30;
pub const MAX_TRACKED_KEYS: usize = 4096;
pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientIpHeader {
    None,
    CfConnectingIp,
    XRealIp,
    XForwardedFor,
}

impl FromStr for ClientIpHeader {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "none" => Ok(ClientIpHeader::None),
            "cf-connecting-ip" => Ok(ClientIpHeader::CfConnectingIp),
            "x-real-ip" => Ok(ClientIpHeader::XRealIp),
            "x-forwarded-for" => Ok(ClientIpHeader::XForwardedFor),
            other => bail!(
                "invalid client-ip-header '{other}'; expected none, cf-connecting-ip, x-real-ip, or x-forwarded-for"
            ),
        }
    }
}

/// IPv4 / IPv6 CIDR matcher for trusted reverse-proxy allowlisting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpCidr {
    V4 { network: u32, prefix: u8 },
    V6 { network: u128, prefix: u8 },
}

impl IpCidr {
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (IpCidr::V4 { network, prefix }, IpAddr::V4(v4)) => {
                let mask = if prefix == 0 {
                    0u32
                } else {
                    !0u32 << (32 - prefix)
                };
                (u32::from(v4) & mask) == (network & mask)
            }
            (IpCidr::V6 { network, prefix }, IpAddr::V6(v6)) => {
                let mask = if prefix == 0 {
                    0u128
                } else {
                    !0u128 << (128 - prefix)
                };
                (u128::from(v6) & mask) == (network & mask)
            }
            // Match IPv4-mapped IPv6 against IPv4 CIDR cleanly
            (IpCidr::V4 { .. }, IpAddr::V6(v6)) => v6
                .to_ipv4_mapped()
                .is_some_and(|v4| self.contains(IpAddr::V4(v4))),
            _ => false,
        }
    }
}

impl FromStr for IpCidr {
    type Err = anyhow::Error;

    fn from_str(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
            let ip: IpAddr = ip_part
                .trim()
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid CIDR IP: {trimmed}"))?;
            let prefix: u8 = prefix_part
                .trim()
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid CIDR prefix: {trimmed}"))?;
            match ip {
                IpAddr::V4(v4) => {
                    if prefix > 32 {
                        bail!("IPv4 CIDR prefix out of range (0..=32): {trimmed}");
                    }
                    Ok(IpCidr::V4 {
                        network: u32::from(v4),
                        prefix,
                    })
                }
                IpAddr::V6(v6) => {
                    if prefix > 128 {
                        bail!("IPv6 CIDR prefix out of range (0..=128): {trimmed}");
                    }
                    Ok(IpCidr::V6 {
                        network: u128::from(v6),
                        prefix,
                    })
                }
            }
        } else {
            let ip: IpAddr = trimmed
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid trusted proxy IP/CIDR: {trimmed}"))?;
            match ip {
                IpAddr::V4(v4) => Ok(IpCidr::V4 {
                    network: u32::from(v4),
                    prefix: 32,
                }),
                IpAddr::V6(v6) => Ok(IpCidr::V6 {
                    network: u128::from(v6),
                    prefix: 128,
                }),
            }
        }
    }
}

pub fn parse_trusted_proxies(raw: &str) -> Result<Vec<IpCidr>> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        out.push(trimmed.parse::<IpCidr>()?);
    }
    Ok(out)
}

#[derive(Clone, Debug)]
pub struct WebConfig {
    pub base_path: String,
    pub trusted_proxies: Vec<IpCidr>,
    pub client_ip_header: ClientIpHeader,
    pub max_concurrent_scans: usize,
    pub global_scan_limit_per_min: usize,
    pub per_target_host_limit_per_min: usize,
    pub request_timeout_secs: u64,
}

impl Default for WebConfig {
    fn default() -> Self {
        Self {
            base_path: "/mcp-shield".to_string(),
            trusted_proxies: Vec::new(),
            client_ip_header: ClientIpHeader::None,
            max_concurrent_scans: DEFAULT_MAX_CONCURRENT_SCANS,
            global_scan_limit_per_min: GLOBAL_SCAN_RATE_LIMIT_PER_MIN,
            per_target_host_limit_per_min: PER_TARGET_HOST_SCAN_LIMIT_PER_MIN,
            request_timeout_secs: DEFAULT_REQUEST_TIMEOUT_SECS,
        }
    }
}

#[derive(Clone)]
pub struct AppState {
    pub corpus: Arc<RedTeamCorpus>,
    pub scan_limiter: Arc<BoundedRateLimiter<IpAddr>>,
    pub global_scan_limiter: Arc<BoundedRateLimiter<u8>>,
    pub target_host_limiter: Arc<BoundedRateLimiter<String>>,
    pub scan_semaphore: Arc<Semaphore>,
    pub audit_limiter: Arc<BoundedRateLimiter<IpAddr>>,
    pub trusted_proxies: Arc<Vec<IpCidr>>,
    pub client_ip_header: ClientIpHeader,
    pub base_path: String,
    pub request_timeout: Duration,
}

/// Memory-bounded keyed fixed-window rate limiter with expired-entry + FIFO eviction so
/// tracked key cardinality can never grow beyond `max_entries`.
pub struct BoundedRateLimiter<K: Eq + Hash + Clone> {
    limit: usize,
    window: Duration,
    max_entries: usize,
    inner: Mutex<RateLimiterState<K>>,
}

struct RateLimiterState<K: Eq + Hash + Clone> {
    buckets: HashMap<K, (Instant, usize)>,
    order: VecDeque<K>,
}

impl<K: Eq + Hash + Clone> BoundedRateLimiter<K> {
    pub fn new(limit: usize, window: Duration, max_entries: usize) -> Self {
        Self {
            limit,
            window,
            max_entries: max_entries.max(16),
            inner: Mutex::new(RateLimiterState {
                buckets: HashMap::new(),
                order: VecDeque::new(),
            }),
        }
    }

    pub fn check_and_record(&self, key: K) -> bool {
        let now = Instant::now();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());

        if let Some((window_start, count)) = guard.buckets.get_mut(&key) {
            if now.duration_since(*window_start) >= self.window {
                *window_start = now;
                *count = 1;
                return true;
            }
            if *count >= self.limit {
                return false;
            }
            *count += 1;
            return true;
        }

        if guard.buckets.len() >= self.max_entries {
            let window = self.window;
            guard
                .buckets
                .retain(|_, (start, _)| now.duration_since(*start) < window);
            let live_keys = guard.buckets.len();
            if live_keys < guard.order.len() {
                let mut new_order = VecDeque::with_capacity(live_keys);
                while let Some(candidate) = guard.order.pop_front() {
                    if guard.buckets.contains_key(&candidate) {
                        new_order.push_back(candidate);
                    }
                }
                guard.order = new_order;
            }
        }

        while guard.buckets.len() >= self.max_entries {
            if let Some(oldest) = guard.order.pop_front() {
                guard.buckets.remove(&oldest);
            } else {
                break;
            }
        }

        guard.buckets.insert(key.clone(), (now, 1));
        guard.order.push_back(key);
        true
    }

    #[cfg(test)]
    pub fn tracked_len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .buckets
            .len()
    }
}

pub fn build_app_state(base_path: &str) -> Result<AppState> {
    build_app_state_with_config(WebConfig {
        base_path: base_path.to_string(),
        ..WebConfig::default()
    })
}

pub fn build_app_state_with_config(cfg: WebConfig) -> Result<AppState> {
    let corpus = Arc::new(load_embedded_corpus()?);
    let normalized = normalize_base_path(&cfg.base_path);
    Ok(AppState {
        corpus,
        scan_limiter: Arc::new(BoundedRateLimiter::new(
            SCAN_RATE_LIMIT_PER_MIN,
            Duration::from_secs(60),
            MAX_TRACKED_KEYS,
        )),
        global_scan_limiter: Arc::new(BoundedRateLimiter::new(
            cfg.global_scan_limit_per_min.max(1),
            Duration::from_secs(60),
            16,
        )),
        target_host_limiter: Arc::new(BoundedRateLimiter::new(
            cfg.per_target_host_limit_per_min.max(1),
            Duration::from_secs(60),
            MAX_TRACKED_KEYS,
        )),
        scan_semaphore: Arc::new(Semaphore::new(cfg.max_concurrent_scans.max(1))),
        audit_limiter: Arc::new(BoundedRateLimiter::new(
            AUDIT_RATE_LIMIT_PER_MIN,
            Duration::from_secs(60),
            MAX_TRACKED_KEYS,
        )),
        trusted_proxies: Arc::new(cfg.trusted_proxies),
        client_ip_header: cfg.client_ip_header,
        base_path: normalized,
        request_timeout: Duration::from_secs(cfg.request_timeout_secs.clamp(1, 120)),
    })
}

pub fn build_router(state: AppState) -> Router {
    let core_routes = || {
        Router::new()
            .route("/", get(handle_ui))
            .route("/healthz", get(handle_healthz))
            .route("/api/v1/vectors", get(handle_vectors))
            .route("/api/v1/samples", get(handle_samples))
            .route(
                "/api/v1/audit-manifest",
                post(handle_audit_manifest).layer(DefaultBodyLimit::max(AUDIT_BODY_LIMIT_BYTES)),
            )
            .route(
                "/api/v1/scan",
                post(handle_scan).layer(DefaultBodyLimit::max(SCAN_BODY_LIMIT_BYTES)),
            )
            .route(
                "/mcp",
                post(handle_mcp_jsonrpc).layer(DefaultBodyLimit::max(MCP_BODY_LIMIT_BYTES)),
            )
    };

    let mut router = core_routes();
    if !state.base_path.is_empty() {
        let prefix = state.base_path.clone();
        let prefix_slash = format!("{prefix}/");
        router = router
            .route(&prefix_slash, get(handle_ui))
            .nest(&prefix, core_routes());
    }

    router
        .layer(middleware::from_fn_with_state(
            state.clone(),
            request_timeout_middleware,
        ))
        .with_state(state)
}

async fn request_timeout_middleware(
    State(state): State<AppState>,
    req: Request,
    next: Next,
) -> Response {
    match tokio::time::timeout(state.request_timeout, next.run(req)).await {
        Ok(resp) => resp,
        Err(_) => json_response(
            StatusCode::GATEWAY_TIMEOUT,
            json!({"error": "request_timeout"}),
        ),
    }
}

pub async fn serve_with_config(listen_addr: &str, cfg: WebConfig) -> Result<()> {
    let base_display = normalize_base_path(&cfg.base_path);
    let proxy_count = cfg.trusted_proxies.len();
    let header_mode = cfg.client_ip_header;
    let state = build_app_state_with_config(cfg)?;
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(listen_addr).await?;
    eprintln!(
        "pba-mcp-shield {} listening on {} (base_path={:?}, trusted_proxies={}, client_ip_header={:?}, vectors=29)",
        crate::VERSION,
        listener.local_addr()?,
        base_display,
        proxy_count,
        header_mode
    );
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;
    Ok(())
}

pub async fn serve(listen_addr: &str, base_path: &str) -> Result<()> {
    serve_with_config(
        listen_addr,
        WebConfig {
            base_path: base_path.to_string(),
            ..WebConfig::default()
        },
    )
    .await
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sigterm) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sigterm.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

fn normalize_base_path(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" {
        String::new()
    } else if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    }
}

/// Resolves the client IP strictly according to configured trusted proxies and client IP header.
/// When `trusted_proxies` is empty or `client_ip_header == None`, ALWAYS uses direct peer IP.
/// When `XForwardedFor` is configured and peer matches `trusted_proxies`, walks from the RIGHT
/// skipping configured trusted-proxy CIDRs and returns the first untrusted IP.
pub fn extract_client_ip(
    headers: &HeaderMap,
    extensions: &Extensions,
    trusted_proxies: &[IpCidr],
    header_mode: ClientIpHeader,
) -> IpAddr {
    let peer_ip = extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));

    if header_mode == ClientIpHeader::None || trusted_proxies.is_empty() {
        return peer_ip;
    }

    let is_trusted = |ip: IpAddr| trusted_proxies.iter().any(|cidr| cidr.contains(ip));
    if !is_trusted(peer_ip) {
        return peer_ip;
    }

    match header_mode {
        ClientIpHeader::None => peer_ip,
        ClientIpHeader::CfConnectingIp => headers
            .get("cf-connecting-ip")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
            .unwrap_or(peer_ip),
        ClientIpHeader::XRealIp => headers
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
            .unwrap_or(peer_ip),
        ClientIpHeader::XForwardedFor => {
            if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
                for raw_part in xff.split(',').rev() {
                    let Ok(candidate) = raw_part.trim().parse::<IpAddr>() else {
                        return peer_ip;
                    };
                    if !is_trusted(candidate) {
                        return candidate;
                    }
                }
            }
            peer_ip
        }
    }
}

fn apply_security_headers(resp: &mut Response, csp: Option<&str>) {
    let headers = resp.headers_mut();
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    if let Some(policy) = csp {
        if let Ok(val) = HeaderValue::from_str(policy) {
            headers.insert(CONTENT_SECURITY_POLICY, val);
        }
    }
}

fn json_response(status: StatusCode, payload: Value) -> Response {
    let mut resp = (status, Json(payload)).into_response();
    apply_security_headers(&mut resp, Some("default-src 'none'; frame-ancestors 'none'"));
    resp
}

fn has_json_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            let main = ct.split(';').next().unwrap_or("").trim();
            main.eq_ignore_ascii_case("application/json")
        })
}

async fn handle_healthz() -> Response {
    json_response(
        StatusCode::OK,
        json!({
            "status": "ok",
            "service": crate::SERVICE_NAME,
            "version": crate::VERSION,
            "vectors": 29
        }),
    )
}

async fn handle_vectors(State(state): State<AppState>) -> Response {
    json_response(
        StatusCode::OK,
        json!({
            "schema_version": state.corpus.schema_version,
            "corpus_id": state.corpus.corpus_id,
            "category_count": state.corpus.categories.len(),
            "vector_count": state.corpus.vectors.len(),
            "categories": state.corpus.categories,
            "vectors": state.corpus.vectors
        }),
    )
}

async fn handle_samples() -> Response {
    json_response(
        StatusCode::OK,
        json!({
            "vulnerable": sample_vulnerable_manifest(),
            "hardened": sample_hardened_pba_manifest()
        }),
    )
}

async fn handle_audit_manifest(
    State(state): State<AppState>,
    extensions: Extensions,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ip = extract_client_ip(
        &headers,
        &extensions,
        &state.trusted_proxies,
        state.client_ip_header,
    );
    if !state.audit_limiter.check_and_record(ip) {
        return json_response(
            StatusCode::TOO_MANY_REQUESTS,
            json!({"error": "rate_limit_exceeded", "limit_per_min": AUDIT_RATE_LIMIT_PER_MIN}),
        );
    }
    if !has_json_content_type(&headers) {
        return json_response(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            json!({"error": "content_type_must_be_application_json"}),
        );
    }
    if body.len() > AUDIT_BODY_LIMIT_BYTES {
        return json_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            json!({"error": "payload_too_large"}),
        );
    }
    let val: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({"error": "invalid_json_body"}),
            );
        }
    };
    let manifest = match parse_manifest_value(&val) {
        Ok(m) => m,
        Err(err) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({"error": "invalid_manifest", "detail": err.to_string()}),
            );
        }
    };

    let report = audit_manifest_input(&manifest);
    let receipt = match generate_receipt(&report, None) {
        Ok(r) => r,
        Err(_) => {
            return json_response(
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({"error": "receipt_generation_blocked"}),
            );
        }
    };
    let sarif = to_sarif_json(&report, &state.corpus);

    json_response(
        StatusCode::OK,
        json!({
            "report": report,
            "receipt": receipt,
            "sarif": sarif
        }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicScanRequest {
    url: String,
}

async fn handle_scan(
    State(state): State<AppState>,
    extensions: Extensions,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ip = extract_client_ip(
        &headers,
        &extensions,
        &state.trusted_proxies,
        state.client_ip_header,
    );
    if !state.scan_limiter.check_and_record(ip) {
        return json_response(
            StatusCode::TOO_MANY_REQUESTS,
            json!({"error": "rate_limit_exceeded", "limit_per_min": SCAN_RATE_LIMIT_PER_MIN}),
        );
    }
    if !state.global_scan_limiter.check_and_record(0u8) {
        return json_response(
            StatusCode::TOO_MANY_REQUESTS,
            json!({"error": "global_scan_rate_limit_exceeded"}),
        );
    }
    if !has_json_content_type(&headers) {
        return json_response(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            json!({"error": "content_type_must_be_application_json"}),
        );
    }
    if body.len() > SCAN_BODY_LIMIT_BYTES {
        return json_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            json!({"error": "payload_too_large"}),
        );
    }
    let req: PublicScanRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(_) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({"error": "invalid_scan_request", "expected": {"url": "https://..."}}),
            );
        }
    };

    let target_host = match extract_normalized_host(&req.url) {
        Ok(h) => h,
        Err(err) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({"error": "scan_rejected", "code": err.safe_public_error_code()}),
            );
        }
    };
    if !state.target_host_limiter.check_and_record(target_host) {
        return json_response(
            StatusCode::TOO_MANY_REQUESTS,
            json!({"error": "target_host_rate_limited"}),
        );
    }

    let Ok(_permit) = Arc::clone(&state.scan_semaphore).try_acquire_owned() else {
        return json_response(
            StatusCode::TOO_MANY_REQUESTS,
            json!({"error": "global_scan_capacity_reached"}),
        );
    };

    // Strict public web mode: HTTPS port 443 only, no query/fragment, no internal hosts, no loopback!
    let opts = LiveScanOptions {
        url: req.url,
        bearer_token: None,
        allow_loopback: false,
        public_web_mode: true,
        timeout_secs: DEFAULT_TIMEOUT_SECS,
    };

    match run_live_scan(&opts).await {
        Ok(scan) => {
            let receipt = match generate_receipt(&scan.report, None) {
                Ok(r) => r,
                Err(_) => {
                    return json_response(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        json!({"error": "receipt_generation_blocked"}),
                    );
                }
            };
            let sarif = to_sarif_json(&scan.report, &state.corpus);
            json_response(
                StatusCode::OK,
                json!({
                    "scan": scan,
                    "receipt": receipt,
                    "sarif": sarif
                }),
            )
        }
        Err(err) => json_response(
            StatusCode::BAD_REQUEST,
            json!({"error": "scan_rejected", "code": err.safe_public_error_code()}),
        ),
    }
}

/// Hardened Remote MCP JSON-RPC 2.0 endpoint (/mcp)
async fn handle_mcp_jsonrpc(
    State(state): State<AppState>,
    extensions: Extensions,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ip = extract_client_ip(
        &headers,
        &extensions,
        &state.trusted_proxies,
        state.client_ip_header,
    );
    if !state.audit_limiter.check_and_record(ip) {
        return json_response(
            StatusCode::TOO_MANY_REQUESTS,
            json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": {"code": -32005, "message": "rate_limit_exceeded"}
            }),
        );
    }
    if !has_json_content_type(&headers) {
        return json_response(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": {"code": -32600, "message": "content_type_must_be_application_json"}
            }),
        );
    }
    if body.len() > MCP_BODY_LIMIT_BYTES {
        return json_response(
            StatusCode::PAYLOAD_TOO_LARGE,
            json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": {"code": -32600, "message": "jsonrpc_payload_too_large"}
            }),
        );
    }

    let env: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            return json_response(
                StatusCode::BAD_REQUEST,
                json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": {"code": -32700, "message": "parse_error"}
                }),
            );
        }
    };

    let Some(obj) = env.as_object() else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": {"code": -32600, "message": "invalid_request"}
            }),
        );
    };

    let id = obj.get("id").cloned().unwrap_or(Value::Null);
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {"code": -32600, "message": "invalid_jsonrpc_version"}
            }),
        );
    }

    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {"code": -32600, "message": "missing_method"}
            }),
        );
    };

    match method {
        "initialize" => json_response(
            StatusCode::OK,
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": { "tools": { "listChanged": false } },
                    "serverInfo": {
                        "name": crate::SERVICE_NAME,
                        "version": crate::VERSION
                    }
                }
            }),
        ),
        "notifications/initialized" => json_response(
            StatusCode::OK,
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {}
            }),
        ),
        "tools/list" => json_response(
            StatusCode::OK,
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "tools": mcp_tool_catalog()
                }
            }),
        ),
        "tools/call" => handle_mcp_tool_call(&state, ip, id, obj.get("params")).await,
        _ => json_response(
            StatusCode::BAD_REQUEST,
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {"code": -32601, "message": "method_not_found"}
            }),
        ),
    }
}

fn mcp_tool_catalog() -> Value {
    json!([
        {
            "name": "mcp_shield_list_vectors",
            "description": "Lists the canonical 29-vector, 6-category PBA MCP security red-team corpus.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "category": {
                        "type": "string",
                        "enum": [
                            "indirect_prompt_injection",
                            "cross_tenant_isolation",
                            "scope_and_auth_escalation",
                            "ui_csp_and_xss_injection",
                            "egress_secret_exfiltration",
                            "jsonrpc_dast_boundary_fuzz"
                        ]
                    }
                }
            }
        },
        {
            "name": "mcp_shield_audit_manifest",
            "description": "Audits an MCP tools/list, resources/list, and optional ui:// HTML manifest offline across all 6 security categories.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["manifest"],
                "properties": {
                    "manifest": {
                        "type": "object"
                    }
                }
            }
        },
        {
            "name": "mcp_shield_scan_public_endpoint",
            "description": "Runs a non-destructive SSRF-pinned HTTPS (port 443) DAST security scan against a public MCP endpoint.",
            "annotations": { "readOnlyHint": true, "destructiveHint": false },
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["url"],
                "properties": {
                    "url": {
                        "type": "string",
                        "pattern": "^https://[^\\s?#]{4,1024}$",
                        "maxLength": 1024
                    }
                }
            }
        }
    ])
}

async fn handle_mcp_tool_call(
    state: &AppState,
    ip: IpAddr,
    id: Value,
    params: Option<&Value>,
) -> Response {
    let Some(params_obj) = params.and_then(Value::as_object) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {"code": -32602, "message": "invalid_params"}
            }),
        );
    };
    let Some(tool_name) = params_obj.get("name").and_then(Value::as_str) else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {"code": -32602, "message": "missing_tool_name"}
            }),
        );
    };
    let args = params_obj
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));
    let Some(args_obj) = args.as_object() else {
        return json_response(
            StatusCode::BAD_REQUEST,
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {"code": -32602, "message": "arguments_must_be_object"}
            }),
        );
    };

    match tool_name {
        "mcp_shield_list_vectors" => {
            for key in args_obj.keys() {
                if key != "category" {
                    return json_response(
                        StatusCode::BAD_REQUEST,
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": {"code": -32602, "message": "unexpected_argument"}
                        }),
                    );
                }
            }
            let filtered = if let Some(cat) = args_obj.get("category") {
                let Some(cat_str) = cat.as_str() else {
                    return json_response(
                        StatusCode::BAD_REQUEST,
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": {"code": -32602, "message": "invalid_category_type"}
                        }),
                    );
                };
                if !state.corpus.categories.iter().any(|c| c.id == cat_str) {
                    return json_response(
                        StatusCode::BAD_REQUEST,
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": {"code": -32602, "message": "unknown_category"}
                        }),
                    );
                }
                state
                    .corpus
                    .vectors
                    .iter()
                    .filter(|v| v.category == cat_str)
                    .cloned()
                    .collect::<Vec<_>>()
            } else {
                state.corpus.vectors.clone()
            };

            let structured = json!({
                "corpus_id": state.corpus.corpus_id,
                "vector_count": filtered.len(),
                "vectors": filtered
            });
            mcp_tool_success(id, structured)
        }
        "mcp_shield_audit_manifest" => {
            for key in args_obj.keys() {
                if key != "manifest" {
                    return json_response(
                        StatusCode::BAD_REQUEST,
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": {"code": -32602, "message": "unexpected_argument"}
                        }),
                    );
                }
            }
            let Some(manifest_val) = args_obj.get("manifest") else {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {"code": -32602, "message": "missing_manifest_argument"}
                    }),
                );
            };
            let manifest = match parse_manifest_value(manifest_val) {
                Ok(m) => m,
                Err(_) => {
                    return json_response(
                        StatusCode::BAD_REQUEST,
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": {"code": -32602, "message": "invalid_manifest_payload"}
                        }),
                    );
                }
            };
            let report = audit_manifest_input(&manifest);
            let receipt = match generate_receipt(&report, None) {
                Ok(r) => r,
                Err(_) => {
                    return json_response(
                        StatusCode::FORBIDDEN,
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": {"code": -32002, "message": "egress_blocked"}
                        }),
                    );
                }
            };
            mcp_tool_success(id, json!({ "report": report, "receipt": receipt }))
        }
        "mcp_shield_scan_public_endpoint" => {
            if !state.scan_limiter.check_and_record(ip) {
                return json_response(
                    StatusCode::TOO_MANY_REQUESTS,
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {"code": -32005, "message": "scan_rate_limit_exceeded"}
                    }),
                );
            }
            if !state.global_scan_limiter.check_and_record(0u8) {
                return json_response(
                    StatusCode::TOO_MANY_REQUESTS,
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {"code": -32005, "message": "global_scan_rate_limit_exceeded"}
                    }),
                );
            }
            for key in args_obj.keys() {
                if key != "url" {
                    return json_response(
                        StatusCode::BAD_REQUEST,
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": {"code": -32602, "message": "unexpected_argument"}
                        }),
                    );
                }
            }
            let Some(url_str) = args_obj.get("url").and_then(Value::as_str) else {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {"code": -32602, "message": "missing_url_argument"}
                    }),
                );
            };
            if url_str.len() > 1024 || !url_str.starts_with("https://") {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {"code": -32602, "message": "https_public_url_required"}
                    }),
                );
            }
            let target_host = match extract_normalized_host(url_str) {
                Ok(h) => h,
                Err(err) => {
                    return json_response(
                        StatusCode::BAD_REQUEST,
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": {"code": -32002, "message": err.safe_public_error_code()}
                        }),
                    );
                }
            };
            if !state.target_host_limiter.check_and_record(target_host) {
                return json_response(
                    StatusCode::TOO_MANY_REQUESTS,
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {"code": -32005, "message": "target_host_rate_limited"}
                    }),
                );
            }
            let Ok(_permit) = Arc::clone(&state.scan_semaphore).try_acquire_owned() else {
                return json_response(
                    StatusCode::TOO_MANY_REQUESTS,
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {"code": -32005, "message": "global_scan_capacity_reached"}
                    }),
                );
            };

            let opts = LiveScanOptions {
                url: url_str.to_string(),
                bearer_token: None,
                allow_loopback: false,
                public_web_mode: true,
                timeout_secs: DEFAULT_TIMEOUT_SECS,
            };
            match run_live_scan(&opts).await {
                Ok(scan) => {
                    let receipt = match generate_receipt(&scan.report, None) {
                        Ok(r) => r,
                        Err(_) => {
                            return json_response(
                                StatusCode::FORBIDDEN,
                                json!({
                                    "jsonrpc": "2.0",
                                    "id": id,
                                    "error": {"code": -32002, "message": "egress_blocked"}
                                }),
                            );
                        }
                    };
                    mcp_tool_success(id, json!({ "scan": scan, "receipt": receipt }))
                }
                Err(err) => json_response(
                    StatusCode::BAD_REQUEST,
                    json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {"code": -32002, "message": err.safe_public_error_code()}
                    }),
                ),
            }
        }
        _ => json_response(
            StatusCode::BAD_REQUEST,
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {"code": -32602, "message": "unknown_tool"}
            }),
        ),
    }
}

fn mcp_tool_success(id: Value, structured: Value) -> Response {
    let summary_text = serde_json::to_string(&structured).unwrap_or_else(|_| "{}".to_string());
    json_response(
        StatusCode::OK,
        json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "content": [{ "type": "text", "text": summary_text }],
                "structuredContent": structured
            }
        }),
    )
}

async fn handle_ui() -> Response {
    let mut nonce_bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut nonce_bytes);
    let nonce = hex::encode(nonce_bytes);
    let csp = format!(
        "default-src 'none'; style-src 'nonce-{nonce}'; script-src 'nonce-{nonce}'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    );

    let html = render_web_ui_html(&nonce);
    let mut resp = Html(html).into_response();
    apply_security_headers(&mut resp, Some(&csp));
    resp
}

fn render_web_ui_html(nonce: &str) -> String {
    let template = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PBA MCP-Shield v0.1.0 | MCP Security Auditor &amp; DAST Scanner</title>
<style nonce="__NONCE__">
:root {
  --bg: #0a0d13;
  --panel: #121722;
  --panel-alt: #182030;
  --border: #263147;
  --gold: #d4af37;
  --gold-soft: #f0d77b;
  --text: #e9eef7;
  --muted: #9aa7bd;
  --pass: #22c55e;
  --warn: #f59e0b;
  --fail: #ef4444;
}
* , *::before, *::after { box-sizing: border-box; }
html, body {
  max-width: 100%;
  overflow-x: clip;
}
body {
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  line-height: 1.5;
  overflow-wrap: break-word;
}
.shell { max-width: 1180px; width: 100%; margin: 0 auto; padding: 28px 20px 64px; }
.topbar {
  display: flex;
  justify-content: space-between;
  align-items: center;
  flex-wrap: wrap;
  gap: 14px;
  border-bottom: 1px solid var(--border);
  padding-bottom: 18px;
  margin-bottom: 22px;
}
.brand { min-width: 0; max-width: 100%; }
.brand h1 { margin: 0; font-size: 1.55rem; color: var(--gold); letter-spacing: 0.02em; overflow-wrap: anywhere; }
.brand p { margin: 4px 0 0; color: var(--muted); font-size: 0.92rem; overflow-wrap: break-word; }
.pill {
  display: inline-block;
  max-width: 100%;
  padding: 5px 11px;
  border-radius: 999px;
  border: 1px solid var(--gold);
  color: var(--gold-soft);
  font-size: 0.78rem;
  font-weight: 600;
}
.tabs { display: flex; gap: 10px; flex-wrap: wrap; margin-bottom: 20px; }
.tab-btn {
  background: var(--panel);
  color: var(--muted);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 9px 16px;
  cursor: pointer;
  font-weight: 600;
  font-size: 0.9rem;
  max-width: 100%;
}
.tab-btn.active {
  background: var(--panel-alt);
  color: var(--gold-soft);
  border-color: var(--gold);
}
.panel {
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 20px;
  margin-bottom: 20px;
  min-width: 0;
  max-width: 100%;
}
.hidden { display: none; }
.controls { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; margin-bottom: 14px; }
button.primary {
  background: var(--gold);
  color: #0b0e14;
  border: none;
  border-radius: 8px;
  padding: 9px 16px;
  font-weight: 700;
  cursor: pointer;
  max-width: 100%;
}
button.secondary {
  background: var(--panel-alt);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 9px 14px;
  font-weight: 600;
  cursor: pointer;
  max-width: 100%;
}
button.secondary:hover { border-color: var(--gold); }
button:disabled { opacity: 0.5; cursor: not-allowed; }
textarea, input[type="url"] {
  width: 100%;
  max-width: 100%;
  background: #0d121b;
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 12px;
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 0.85rem;
}
textarea { min-height: 230px; resize: vertical; }
.kpis {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 12px;
  margin: 18px 0;
}
.kpi {
  background: var(--panel-alt);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 14px;
  min-width: 0;
}
.kpi-label { font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }
.kpi-val { font-size: 1.45rem; font-weight: 700; margin-top: 4px; overflow-wrap: anywhere; }
.grade-pass { color: var(--pass); }
.grade-warn { color: var(--warn); }
.grade-fail { color: var(--fail); }
.table-wrap {
  width: 100%;
  max-width: 100%;
  overflow-x: auto;
  -webkit-overflow-scrolling: touch;
  margin-top: 12px;
}
table.responsive-table {
  width: 100%;
  border-collapse: collapse;
}
.responsive-table th, .responsive-table td {
  text-align: left;
  padding: 10px 12px;
  border-bottom: 1px solid var(--border);
  font-size: 0.88rem;
  vertical-align: top;
  overflow-wrap: anywhere;
  word-break: break-word;
}
.responsive-table th {
  color: var(--gold-soft);
  background: #161d2b;
  white-space: nowrap;
}
.col-nowrap { white-space: nowrap; }
.sev-badge {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 6px;
  font-size: 0.75rem;
  font-weight: 700;
  text-transform: uppercase;
  white-space: nowrap;
}
.sev-critical { background: #450a0a; color: #fca5a5; }
.sev-high { background: #431407; color: #fdba74; }
.sev-medium { background: #422006; color: #fcd34d; }
.sev-low { background: #172554; color: #93c5fd; }
.sev-info { background: #1e293b; color: #cbd5e1; }
.status-msg { color: var(--muted); font-size: 0.88rem; margin-top: 8px; overflow-wrap: anywhere; }
.status-err { color: #fca5a5; font-size: 0.88rem; margin-top: 8px; overflow-wrap: anywhere; }
.cat-block { margin-bottom: 22px; min-width: 0; max-width: 100%; }
.cat-title { color: var(--gold-soft); margin: 0 0 6px; font-size: 1.05rem; overflow-wrap: anywhere; }
.cat-inv { color: var(--muted); font-size: 0.86rem; margin: 0 0 10px; overflow-wrap: break-word; }
footer {
  margin-top: 28px;
  padding-top: 16px;
  border-top: 1px solid var(--border);
  color: var(--muted);
  font-size: 0.85rem;
  overflow-wrap: break-word;
}
code {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 0.84em;
  overflow-wrap: anywhere;
  word-break: break-word;
  background: rgba(255, 255, 255, 0.05);
  padding: 1px 5px;
  border-radius: 4px;
}
.id-code {
  white-space: nowrap;
  font-weight: 700;
}
@media (max-width: 760px) {
  .shell { padding: 16px 12px 48px; }
  .brand h1 { font-size: 1.28rem; }
  .panel { padding: 14px 12px; }
  .tabs { gap: 8px; }
  .tab-btn { flex: 1 1 auto; text-align: center; padding: 9px 10px; font-size: 0.85rem; }
  .controls button { flex: 1 1 140px; }
  .kpis { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; }
  .kpi { padding: 12px; }
  .kpi-val { font-size: 1.25rem; }
  .table-wrap { overflow-x: visible; }
  .responsive-table thead { display: none; }
  .responsive-table,
  .responsive-table tbody,
  .responsive-table tr,
  .responsive-table td {
    display: block;
    width: 100%;
    max-width: 100%;
  }
  .responsive-table tr {
    background: var(--panel-alt);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 12px 14px;
    margin-bottom: 12px;
  }
  .responsive-table td {
    padding: 7px 0;
    border-bottom: 1px solid rgba(38, 49, 71, 0.55);
    white-space: normal;
  }
  .responsive-table td:first-child { padding-top: 0; }
  .responsive-table td:last-child { border-bottom: none; padding-bottom: 0; }
  .responsive-table td::before {
    content: attr(data-label);
    display: block;
    font-size: 0.7rem;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--gold-soft);
    margin-bottom: 3px;
  }
  .responsive-table td.empty-cell::before { content: none; }
}
</style>
</head>
<body>
<div class="shell">
  <div class="topbar">
    <div class="brand">
      <h1>Purpose Built Automation: MCP-Shield v0.1.0</h1>
      <p>Single-Source 29-Vector MCP Manifest Auditor, SSRF-Pinned Public DAST Scanner, SARIF 2.1.0 &amp; SHA-256 Receipts</p>
    </div>
    <div class="pill">29 Vectors | 6 Categories | Strict CSP</div>
  </div>

  <div class="tabs" role="tablist">
    <button type="button" class="tab-btn active" id="tab-manifest-btn">Manifest Auditor</button>
    <button type="button" class="tab-btn" id="tab-scan-btn">Live Public HTTPS Scanner</button>
    <button type="button" class="tab-btn" id="tab-vectors-btn">29-Vector Corpus</button>
  </div>

  <section id="panel-manifest" class="panel">
    <div class="controls">
      <button type="button" class="secondary" id="btn-load-vuln">Load Vulnerable MCP</button>
      <button type="button" class="secondary" id="btn-load-hardened">Load Hardened PBA MCP</button>
      <button type="button" class="primary" id="btn-run-audit">Run Manifest Audit</button>
      <button type="button" class="secondary" id="btn-dl-receipt" disabled>Download Receipt JSON</button>
      <button type="button" class="secondary" id="btn-dl-sarif" disabled>Download SARIF 2.1.0</button>
    </div>
    <textarea id="manifest-input" spellcheck="false" aria-label="MCP Manifest JSON"></textarea>
    <div id="audit-status" class="status-msg">Load a sample or paste your MCP tools/list + resources/list + ui:// JSON manifest.</div>
    <div id="audit-results"></div>
  </section>

  <section id="panel-scan" class="panel hidden">
    <div class="controls">
      <input type="url" id="scan-url-input" placeholder="https://mcp.example.com/mcp" aria-label="Public HTTPS MCP Endpoint URL">
    </div>
    <div class="controls">
      <button type="button" class="primary" id="btn-run-scan">Scan Public HTTPS Endpoint</button>
      <button type="button" class="secondary" id="btn-scan-dl-receipt" disabled>Download Receipt JSON</button>
      <button type="button" class="secondary" id="btn-scan-dl-sarif" disabled>Download SARIF 2.1.0</button>
    </div>
    <div id="scan-status" class="status-msg">Strict HTTPS port-443 SSRF-pinned scanner (private, loopback, link-local, CGNAT, and internal hosts are rejected fail-closed; 10 req/min/IP).</div>
    <div id="scan-results"></div>
  </section>

  <section id="panel-vectors" class="panel hidden">
    <div id="vectors-status" class="status-msg">Loading embedded 29-vector corpus...</div>
    <div id="vectors-container"></div>
  </section>

  <footer>
    Purpose Built Automation LLC | Apache-2.0 Open-Core MCP Security Engine | Advisory engagements and custom MCP hardening reviews begin with formal requirements gathering. Remote MCP endpoint available at <code>POST ./mcp</code>.
  </footer>
</div>

<script nonce="__NONCE__">
(function() {
  "use strict";

  function apiUrl(relPath) {
    var base = window.location.pathname;
    if (!base.endsWith("/")) {
      base = base + "/";
    }
    return base + relPath.replace(/^\/+/, "");
  }

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) { node.className = className; }
    if (text !== undefined && text !== null) { node.textContent = String(text); }
    return node;
  }

  function triggerJsonDownload(filename, obj) {
    var blob = new Blob([JSON.stringify(obj, null, 2)], { type: "application/json" });
    var url = URL.createObjectURL(blob);
    var a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function() { URL.revokeObjectURL(url); }, 1000);
  }

  function renderReportInto(container, report, receipt) {
    clearNode(container);
    var kpis = el("div", "kpis");
    var gradeClass = report.grade === "pass" ? "grade-pass" : (report.grade === "warn" ? "grade-warn" : "grade-fail");

    var cards = [
      ["Grade", String(report.grade).toUpperCase(), gradeClass],
      ["Risk Score", report.risk_score + " / 100", ""],
      ["Posture Score", report.posture_score + " / 100", ""],
      ["Checks Executed", String(report.checks_executed), ""],
      ["Findings", String(report.checks_failed), ""]
    ];
    cards.forEach(function(item) {
      var card = el("div", "kpi");
      card.appendChild(el("div", "kpi-label", item[0]));
      card.appendChild(el("div", "kpi-val " + item[2], item[1]));
      kpis.appendChild(card);
    });
    container.appendChild(kpis);

    if (receipt && receipt.receipt_sha256) {
      var rc = el("div", "status-msg", "Receipt " + receipt.run_id + " | SHA-256: " + receipt.receipt_sha256);
      container.appendChild(rc);
    }

    var wrap = el("div", "table-wrap");
    var table = el("table", "responsive-table");
    var thead = el("thead");
    var hr = el("tr");
    ["Vector", "Severity", "Target", "Summary", "Remediation"].forEach(function(h) {
      hr.appendChild(el("th", "", h));
    });
    thead.appendChild(hr);
    table.appendChild(thead);

    var tbody = el("tbody");
    if (!report.findings || report.findings.length === 0) {
      var trEmpty = el("tr");
      var tdEmpty = el("td", "empty-cell", "No findings detected. All inspected MCP controls passed.");
      tdEmpty.colSpan = 5;
      trEmpty.appendChild(tdEmpty);
      tbody.appendChild(trEmpty);
    } else {
      report.findings.forEach(function(f) {
        var tr = el("tr");
        var tdVec = el("td", "col-nowrap");
        tdVec.setAttribute("data-label", "Vector");
        tdVec.appendChild(el("code", "id-code", f.vector_id));
        tr.appendChild(tdVec);

        var tdSev = el("td", "col-nowrap");
        tdSev.setAttribute("data-label", "Severity");
        tdSev.appendChild(el("span", "sev-badge sev-" + f.severity, f.severity));
        tr.appendChild(tdSev);

        var tdTarget = el("td");
        tdTarget.setAttribute("data-label", "Target");
        tdTarget.appendChild(el("code", "", f.target));
        tr.appendChild(tdTarget);

        var tdSummary = el("td", "", f.summary);
        tdSummary.setAttribute("data-label", "Summary");
        tr.appendChild(tdSummary);

        var tdRem = el("td", "", f.remediation);
        tdRem.setAttribute("data-label", "Remediation");
        tr.appendChild(tdRem);
        tbody.appendChild(tr);
      });
    }
    table.appendChild(tbody);
    wrap.appendChild(table);
    container.appendChild(wrap);
  }

  var tabManifestBtn = document.getElementById("tab-manifest-btn");
  var tabScanBtn = document.getElementById("tab-scan-btn");
  var tabVectorsBtn = document.getElementById("tab-vectors-btn");
  var panelManifest = document.getElementById("panel-manifest");
  var panelScan = document.getElementById("panel-scan");
  var panelVectors = document.getElementById("panel-vectors");

  function activateTab(which) {
    [tabManifestBtn, tabScanBtn, tabVectorsBtn].forEach(function(b) { b.classList.remove("active"); });
    [panelManifest, panelScan, panelVectors].forEach(function(p) { p.classList.add("hidden"); });
    if (which === "manifest") {
      tabManifestBtn.classList.add("active");
      panelManifest.classList.remove("hidden");
    } else if (which === "scan") {
      tabScanBtn.classList.add("active");
      panelScan.classList.remove("hidden");
    } else {
      tabVectorsBtn.classList.add("active");
      panelVectors.classList.remove("hidden");
      loadVectorsOnce();
    }
  }

  tabManifestBtn.addEventListener("click", function() { activateTab("manifest"); });
  tabScanBtn.addEventListener("click", function() { activateTab("scan"); });
  tabVectorsBtn.addEventListener("click", function() { activateTab("vectors"); });

  var manifestInput = document.getElementById("manifest-input");
  var auditStatus = document.getElementById("audit-status");
  var auditResults = document.getElementById("audit-results");
  var btnDlReceipt = document.getElementById("btn-dl-receipt");
  var btnDlSarif = document.getElementById("btn-dl-sarif");
  var lastAuditPayload = null;
  var samplesCache = null;

  function fetchSamples() {
    if (samplesCache) { return Promise.resolve(samplesCache); }
    return fetch(apiUrl("api/v1/samples")).then(function(r) { return r.json(); }).then(function(d) {
      samplesCache = d;
      return d;
    });
  }

  document.getElementById("btn-load-vuln").addEventListener("click", function() {
    fetchSamples().then(function(s) {
      manifestInput.value = JSON.stringify(s.vulnerable, null, 2);
      auditStatus.className = "status-msg";
      auditStatus.textContent = "Loaded vulnerable MCP demo manifest. Click Run Manifest Audit to inspect findings.";
    }).catch(function() {
      auditStatus.className = "status-err";
      auditStatus.textContent = "Failed to load sample manifest.";
    });
  });

  document.getElementById("btn-load-hardened").addEventListener("click", function() {
    fetchSamples().then(function(s) {
      manifestInput.value = JSON.stringify(s.hardened, null, 2);
      auditStatus.className = "status-msg";
      auditStatus.textContent = "Loaded hardened PBA MCP manifest. Click Run Manifest Audit to verify passing controls.";
    }).catch(function() {
      auditStatus.className = "status-err";
      auditStatus.textContent = "Failed to load sample manifest.";
    });
  });

  document.getElementById("btn-run-audit").addEventListener("click", function() {
    var raw = manifestInput.value.trim();
    if (!raw) {
      auditStatus.className = "status-err";
      auditStatus.textContent = "Manifest JSON input is empty.";
      return;
    }
    auditStatus.className = "status-msg";
    auditStatus.textContent = "Running offline 29-vector manifest audit...";
    fetch(apiUrl("api/v1/audit-manifest"), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: raw
    }).then(function(resp) {
      return resp.json().then(function(data) { return { ok: resp.ok, data: data }; });
    }).then(function(res) {
      if (!res.ok) {
        auditStatus.className = "status-err";
        auditStatus.textContent = "Audit rejected: " + (res.data.detail || res.data.error || "invalid request");
        return;
      }
      lastAuditPayload = res.data;
      btnDlReceipt.disabled = false;
      btnDlSarif.disabled = false;
      auditStatus.className = "status-msg";
      auditStatus.textContent = "Audit complete.";
      renderReportInto(auditResults, res.data.report, res.data.receipt);
    }).catch(function() {
      auditStatus.className = "status-err";
      auditStatus.textContent = "Network or JSON parse error during audit.";
    });
  });

  btnDlReceipt.addEventListener("click", function() {
    if (lastAuditPayload && lastAuditPayload.receipt) {
      triggerJsonDownload("mcp-shield-receipt.v1.json", lastAuditPayload.receipt);
    }
  });
  btnDlSarif.addEventListener("click", function() {
    if (lastAuditPayload && lastAuditPayload.sarif) {
      triggerJsonDownload("mcp-shield-report.sarif.json", lastAuditPayload.sarif);
    }
  });

  var scanUrlInput = document.getElementById("scan-url-input");
  var scanStatus = document.getElementById("scan-status");
  var scanResults = document.getElementById("scan-results");
  var btnScanDlReceipt = document.getElementById("btn-scan-dl-receipt");
  var btnScanDlSarif = document.getElementById("btn-scan-dl-sarif");
  var lastScanPayload = null;

  document.getElementById("btn-run-scan").addEventListener("click", function() {
    var targetUrl = scanUrlInput.value.trim();
    if (!targetUrl.startsWith("https://")) {
      scanStatus.className = "status-err";
      scanStatus.textContent = "Public web scanner strictly requires an https:// endpoint URL.";
      return;
    }
    scanStatus.className = "status-msg";
    scanStatus.textContent = "Running SSRF-pinned non-destructive live DAST scan...";
    fetch(apiUrl("api/v1/scan"), {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: targetUrl })
    }).then(function(resp) {
      return resp.json().then(function(data) { return { ok: resp.ok, data: data }; });
    }).then(function(res) {
      if (!res.ok) {
        scanStatus.className = "status-err";
        scanStatus.textContent = "Scan blocked: " + (res.data.code || res.data.error || "request rejected");
        return;
      }
      lastScanPayload = res.data;
      btnScanDlReceipt.disabled = false;
      btnScanDlSarif.disabled = false;
      scanStatus.className = "status-msg";
      scanStatus.textContent = "Live DAST scan complete.";
      renderReportInto(scanResults, res.data.scan.report, res.data.receipt);
    }).catch(function() {
      scanStatus.className = "status-err";
      scanStatus.textContent = "Scan request failed.";
    });
  });

  btnScanDlReceipt.addEventListener("click", function() {
    if (lastScanPayload && lastScanPayload.receipt) {
      triggerJsonDownload("mcp-shield-live-receipt.v1.json", lastScanPayload.receipt);
    }
  });
  btnScanDlSarif.addEventListener("click", function() {
    if (lastScanPayload && lastScanPayload.sarif) {
      triggerJsonDownload("mcp-shield-live.sarif.json", lastScanPayload.sarif);
    }
  });

  var vectorsLoaded = false;
  function loadVectorsOnce() {
    if (vectorsLoaded) { return; }
    var status = document.getElementById("vectors-status");
    var container = document.getElementById("vectors-container");
    fetch(apiUrl("api/v1/vectors")).then(function(r) { return r.json(); }).then(function(data) {
      vectorsLoaded = true;
      status.textContent = "Loaded " + data.vector_count + " canonical vectors across " + data.category_count + " categories (" + data.corpus_id + ").";
      clearNode(container);
      data.categories.forEach(function(cat) {
        var block = el("div", "cat-block");
        block.appendChild(el("h3", "cat-title", cat.title + " (" + cat.id + ")"));
        block.appendChild(el("p", "cat-inv", cat.invariant));
        var wrap = el("div", "table-wrap");
        var tbl = el("table", "responsive-table");
        var th = el("thead");
        var hr = el("tr");
        ["ID", "Severity", "Target", "Title"].forEach(function(h) { hr.appendChild(el("th", "", h)); });
        th.appendChild(hr);
        tbl.appendChild(th);
        var tb = el("tbody");
        data.vectors.filter(function(v) { return v.category === cat.id; }).forEach(function(v) {
          var tr = el("tr");
          var tdId = el("td", "col-nowrap");
          tdId.setAttribute("data-label", "ID");
          tdId.appendChild(el("code", "id-code", v.id));
          tr.appendChild(tdId);
          var tdSev = el("td", "col-nowrap");
          tdSev.setAttribute("data-label", "Severity");
          tdSev.appendChild(el("span", "sev-badge sev-" + v.severity, v.severity));
          tr.appendChild(tdSev);
          var tdTarget = el("td");
          tdTarget.setAttribute("data-label", "Target");
          tdTarget.appendChild(el("code", "", v.target));
          tr.appendChild(tdTarget);
          var tdTitle = el("td", "", v.title);
          tdTitle.setAttribute("data-label", "Title");
          tr.appendChild(tdTitle);
          tb.appendChild(tr);
        });
        tbl.appendChild(tb);
        wrap.appendChild(tbl);
        block.appendChild(wrap);
        container.appendChild(block);
      });
    }).catch(function() {
      status.className = "status-err";
      status.textContent = "Failed to load vector corpus.";
    });
  }
})();
</script>
</body>
</html>
"##;
    template.replace("__NONCE__", nonce)
}

/// Ensures Ipv6Addr import stays utilized cleanly in CIDR helpers/tests.
#[allow(dead_code)]
fn _ipv6_loopback() -> Ipv6Addr {
    Ipv6Addr::LOCALHOST
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    #[test]
    fn client_ip_extraction_prevents_spoofing_and_walks_xff_from_right_b1() {
        let mut headers = HeaderMap::new();
        headers.insert("x-real-ip", HeaderValue::from_static("198.51.100.77"));
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.1, 203.0.113.5, 192.0.2.2"),
        );
        headers.insert("cf-connecting-ip", HeaderValue::from_static("198.51.100.88"));

        let mut ext = Extensions::new();
        ext.insert(ConnectInfo(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(10, 77, 0, 1)),
            44321,
        )));

        // Default (empty trusted_proxies, header=None): ignores ALL spoofed headers
        let direct = extract_client_ip(&headers, &ext, &[], ClientIpHeader::None);
        assert_eq!(direct, IpAddr::V4(Ipv4Addr::new(10, 77, 0, 1)));

        // Even if header mode is set, untrusted peer cannot spoof headers
        let non_matching_proxies = parse_trusted_proxies("192.0.2.0/24").unwrap();
        let untrusted = extract_client_ip(
            &headers,
            &ext,
            &non_matching_proxies,
            ClientIpHeader::XForwardedFor,
        );
        assert_eq!(untrusted, IpAddr::V4(Ipv4Addr::new(10, 77, 0, 1)));

        // Trusted proxy 192.0.2.0/24 with XFF: skips right-hand trusted proxy 192.0.2.2 and picks 203.0.113.5 (NOT spoofed leftmost 198.51.100.1)
        let trusted = parse_trusted_proxies("192.0.2.0/24,::1/128").unwrap();
        let xff_ip = extract_client_ip(&headers, &ext, &trusted, ClientIpHeader::XForwardedFor);
        assert_eq!(xff_ip, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5)));

        // Trusted proxy with CF-Connecting-IP
        let cf_ip = extract_client_ip(&headers, &ext, &trusted, ClientIpHeader::CfConnectingIp);
        assert_eq!(cf_ip, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 88)));
    }

    #[tokio::test]
    async fn web_ui_enforces_unique_per_request_csp_nonce_and_dom_hygiene() {
        let state = build_app_state("/mcp-shield").unwrap();
        let app = build_router(state);

        let r1 = app
            .clone()
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::OK);
        let csp1 = r1
            .headers()
            .get(CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(csp1.contains("default-src 'none'"));
        assert!(csp1.contains("frame-ancestors 'none'"));
        assert!(!csp1.contains("unsafe-inline"));

        let body1 = axum::body::to_bytes(r1.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let html1 = String::from_utf8(body1.to_vec()).unwrap();
        assert!(!html1.to_ascii_lowercase().contains("innerhtml"));
        assert!(!html1.contains('\u{2014}'));
        assert!(html1.contains(".textContent"));

        let r2 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/mcp-shield/")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::OK);
        let csp2 = r2
            .headers()
            .get(CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert_ne!(csp1, csp2, "CSP nonces must be unique per request");
    }

    #[tokio::test]
    async fn scan_enforces_closed_errors_per_ip_per_target_and_concurrency_caps_b1_b2() {
        let cfg = WebConfig {
            base_path: "/mcp-shield".to_string(),
            trusted_proxies: parse_trusted_proxies("127.0.0.1/32").unwrap(),
            client_ip_header: ClientIpHeader::XRealIp,
            max_concurrent_scans: 2,
            global_scan_limit_per_min: 60,
            per_target_host_limit_per_min: 4,
            request_timeout_secs: 20,
        };
        let state = build_app_state_with_config(cfg).unwrap();
        let app = build_router(state.clone());

        // 1. Per-target-host cooldown across 5 DISTINCT client IPs hitting the same target host
        for i in 1..=5u8 {
            let req = Request::builder()
                .method("POST")
                .uri("/api/v1/scan")
                .header(CONTENT_TYPE, "application/json")
                .header("x-real-ip", format!("198.51.100.{i}"))
                .body(Body::from(r#"{"url":"https://127.0.0.1/mcp"}"#))
                .unwrap();
            let resp = app.clone().oneshot(req).await.unwrap();
            let status = resp.status();
            let body: Value = serde_json::from_slice(
                &axum::body::to_bytes(resp.into_body(), 65536).await.unwrap(),
            )
            .unwrap();
            if i <= 4 {
                assert_eq!(status, StatusCode::BAD_REQUEST);
                // B2: Closed error code must never leak raw internal IP
                assert_eq!(body["code"], "target_host_rejected");
                assert!(!serde_json::to_string(&body).unwrap().contains("127.0.0.1"));
            } else {
                assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
                assert_eq!(body["error"], "target_host_rate_limited");
            }
        }

        // 2. Global concurrency semaphore saturation returns 429 global_scan_capacity_reached
        let _p1 = Arc::clone(&state.scan_semaphore)
            .try_acquire_owned()
            .unwrap();
        let _p2 = Arc::clone(&state.scan_semaphore)
            .try_acquire_owned()
            .unwrap();
        let sat_req = Request::builder()
            .method("POST")
            .uri("/api/v1/scan")
            .header(CONTENT_TYPE, "application/json")
            .header("x-real-ip", "203.0.113.55")
            .body(Body::from(r#"{"url":"https://10.0.0.1/mcp"}"#))
            .unwrap();
        let sat_resp = app.clone().oneshot(sat_req).await.unwrap();
        assert_eq!(sat_resp.status(), StatusCode::TOO_MANY_REQUESTS);
        let sat_body: Value = serde_json::from_slice(
            &axum::body::to_bytes(sat_resp.into_body(), 65536)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(sat_body["error"], "global_scan_capacity_reached");
        drop(_p1);
        drop(_p2);

        // 3. Non-443 port rejected with closed port_443_required code
        let port_req = Request::builder()
            .method("POST")
            .uri("/api/v1/scan")
            .header(CONTENT_TYPE, "application/json")
            .header("x-real-ip", "203.0.113.56")
            .body(Body::from(r#"{"url":"https://93.184.216.34:8443/mcp"}"#))
            .unwrap();
        let port_resp = app.clone().oneshot(port_req).await.unwrap();
        assert_eq!(port_resp.status(), StatusCode::BAD_REQUEST);
        let port_body: Value = serde_json::from_slice(
            &axum::body::to_bytes(port_resp.into_body(), 65536)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(port_body["code"], "port_443_required");
    }

    #[tokio::test]
    async fn healthz_vectors_and_per_ip_rate_limit_work() {
        let state = build_app_state("/mcp-shield").unwrap();
        let app = build_router(state);

        let hz = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(hz.status(), StatusCode::OK);
        let hz_json: Value =
            serde_json::from_slice(&axum::body::to_bytes(hz.into_body(), 65536).await.unwrap())
                .unwrap();
        assert_eq!(hz_json["vectors"], 29);
        assert_eq!(hz_json["version"], "0.1.0");

        let vec_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/mcp-shield/api/v1/vectors")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(vec_resp.status(), StatusCode::OK);
        let vec_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(vec_resp.into_body(), 256 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(vec_json["vector_count"], 29);
        assert_eq!(vec_json["category_count"], 6);

        // Per-IP rate limit (10/min) cannot be bypassed by spoofing X-Real-IP when trusted_proxies is empty!
        for i in 0..=SCAN_RATE_LIMIT_PER_MIN {
            let scan_req = Request::builder()
                .method("POST")
                .uri("/api/v1/scan")
                .header(CONTENT_TYPE, "application/json")
                .header("x-real-ip", format!("203.0.113.{}", i + 1))
                .body(Body::from(format!(
                    r#"{{"url":"https://10.0.0.{}/mcp"}}"#,
                    i + 1
                )))
                .unwrap();
            let resp = app.clone().oneshot(scan_req).await.unwrap();
            if i < SCAN_RATE_LIMIT_PER_MIN {
                assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
            } else {
                assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
            }
        }
    }

    #[tokio::test]
    async fn mcp_jsonrpc_endpoint_serves_tools_and_blocks_ssrf() {
        let state = build_app_state("").unwrap();
        let app = build_router(state);

        let list_req = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                r#"{"jsonrpc":"2.0","id":"t1","method":"tools/list","params":{}}"#,
            ))
            .unwrap();
        let list_resp = app.clone().oneshot(list_req).await.unwrap();
        assert_eq!(list_resp.status(), StatusCode::OK);
        let list_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(list_resp.into_body(), 65536)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(list_json["result"]["tools"].as_array().unwrap().len(), 3);

        let vec_call = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                r#"{"jsonrpc":"2.0","id":"t2","method":"tools/call","params":{"name":"mcp_shield_list_vectors","arguments":{}}}"#,
            ))
            .unwrap();
        let vec_resp = app.clone().oneshot(vec_call).await.unwrap();
        assert_eq!(vec_resp.status(), StatusCode::OK);
        let vec_json: Value = serde_json::from_slice(
            &axum::body::to_bytes(vec_resp.into_body(), 256 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(vec_json["result"]["structuredContent"]["vector_count"], 29);

        let ssrf_call = Request::builder()
            .method("POST")
            .uri("/mcp")
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(
                r#"{"jsonrpc":"2.0","id":"t3","method":"tools/call","params":{"name":"mcp_shield_scan_public_endpoint","arguments":{"url":"https://127.0.0.1:8443/mcp"}}}"#,
            ))
            .unwrap();
        let ssrf_resp = app.clone().oneshot(ssrf_call).await.unwrap();
        assert_eq!(ssrf_resp.status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn bounded_rate_limiter_evicts_when_at_capacity() {
        let limiter = BoundedRateLimiter::new(5, Duration::from_secs(60), 32);
        for i in 0u32..100 {
            let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, (i % 250) as u8));
            let _ = limiter.check_and_record(ip);
        }
        assert!(limiter.tracked_len() <= 32);
    }

    #[tokio::test]
    async fn request_timeout_middleware_returns_504_on_slow_handler_w5() {
        let mut state = build_app_state("").unwrap();
        state.request_timeout = Duration::from_millis(25);
        let app = Router::new()
            .route(
                "/slow",
                get(|| async {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    StatusCode::OK
                }),
            )
            .layer(middleware::from_fn_with_state(
                state.clone(),
                request_timeout_middleware,
            ))
            .with_state(state);

        let resp = app
            .oneshot(Request::builder().uri("/slow").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::GATEWAY_TIMEOUT);
    }

    #[test]
    fn web_ui_enforces_mobile_zero_overflow_responsive_tables() {
        let html = render_web_ui_html("deadbeef");
        assert!(html.contains("overflow-wrap: anywhere;"));
        assert!(html.contains("@media (max-width: 760px)"));
        assert!(html.contains("table-wrap"));
        assert!(html.contains("responsive-table"));
        assert!(html.contains("data-label"));
        assert!(!html.contains('\u{2014}'));
    }
}

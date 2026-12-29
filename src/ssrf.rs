use reqwest::{redirect, Client, Response};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use thiserror::Error;
use tokio::net::lookup_host;
use url::Url;

pub const DEFAULT_TIMEOUT_SECS: u64 = 6;
pub const DNS_LOOKUP_TIMEOUT_SECS: u64 = 3;
pub const MAX_RESPONSE_BYTES: usize = 1024 * 1024; // 1 MiB

const BLOCKED_INTERNAL_SUFFIXES: &[&str] = &[
    ".local",
    ".internal",
    ".localhost",
    ".lan",
    ".home.arpa",
    ".svc",
    ".cluster.local",
];

#[derive(Debug, Error)]
pub enum SsrfError {
    #[error("invalid_url: {0}")]
    InvalidUrl(String),
    #[error("disallowed_scheme: only https is allowed (got {0})")]
    DisallowedScheme(String),
    #[error("disallowed_port: public web scans require port 443 (got {0})")]
    DisallowedPort(u16),
    #[error("query_or_fragment_forbidden_in_public_mode")]
    QueryOrFragmentForbidden,
    #[error("internal_or_single_label_host_forbidden")]
    InternalHostForbidden,
    #[error("embedded_credentials_forbidden")]
    EmbeddedCredentials,
    #[error("missing_host")]
    MissingHost,
    #[error("dns_resolution_timeout")]
    DnsTimeout,
    #[error("dns_resolution_failed: {0}")]
    DnsResolutionFailed(String),
    #[error("blocked_ip_address: {ip} ({reason})")]
    BlockedIp { ip: IpAddr, reason: &'static str },
    #[error("http_client_build_failed: {0}")]
    ClientBuild(String),
    #[error("response_too_large: exceeds {0} bytes")]
    ResponseTooLarge(usize),
    #[error("http_read_failed: {0}")]
    ReadFailed(String),
    #[error("scan_wall_clock_timeout")]
    ScanTimeout,
}

impl SsrfError {
    /// Returns a closed, oracle-resistant error code safe to expose on public web/MCP APIs
    /// without revealing resolved internal IPs or distinguishing internal DNS vs blocked IP states.
    pub fn safe_public_error_code(&self) -> &'static str {
        match self {
            SsrfError::InvalidUrl(_) | SsrfError::MissingHost => "invalid_target_url",
            SsrfError::DisallowedScheme(_) => "https_required",
            SsrfError::DisallowedPort(_) => "port_443_required",
            SsrfError::QueryOrFragmentForbidden => "query_or_fragment_not_allowed",
            SsrfError::EmbeddedCredentials => "embedded_credentials_not_allowed",
            SsrfError::InternalHostForbidden
            | SsrfError::DnsTimeout
            | SsrfError::DnsResolutionFailed(_)
            | SsrfError::BlockedIp { .. } => "target_host_rejected",
            SsrfError::ResponseTooLarge(_) => "target_response_too_large",
            SsrfError::ScanTimeout => "scan_timeout",
            SsrfError::ClientBuild(_) | SsrfError::ReadFailed(_) => "scan_transport_error",
        }
    }
}

#[derive(Debug, Clone)]
pub struct SsrfPolicy {
    pub allow_loopback: bool,
    pub public_web_mode: bool,
    pub timeout_secs: u64,
    pub max_response_bytes: usize,
}

impl SsrfPolicy {
    /// Strict public web policy: HTTPS port 443 only, no query/fragment, no dotless/internal
    /// hostnames, zero loopback/private/link-local/CGNAT/non-global IPs.
    pub fn strict_public() -> Self {
        Self {
            allow_loopback: false,
            public_web_mode: true,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            max_response_bytes: MAX_RESPONSE_BYTES,
        }
    }

    /// CLI policy: optional explicit --allow-loopback for local dev testing; never used by web server.
    pub fn cli(allow_loopback: bool, timeout_secs: u64) -> Self {
        Self {
            allow_loopback,
            public_web_mode: false,
            timeout_secs: timeout_secs.clamp(1, 30),
            max_response_bytes: MAX_RESPONSE_BYTES,
        }
    }
}

pub struct PinnedTarget {
    pub url: Url,
    pub origin_url: Url,
    pub host: String,
    pub port: u16,
    pub pinned_addrs: Vec<SocketAddr>,
    pub client: Client,
    pub max_response_bytes: usize,
}

/// Validates that an IP address is globally routable (or loopback when explicitly permitted).
pub fn validate_ip(ip: IpAddr, allow_loopback: bool) -> Result<(), SsrfError> {
    match ip {
        IpAddr::V4(v4) => validate_ipv4(v4, ip, allow_loopback),
        IpAddr::V6(v6) => validate_ipv6(v6, allow_loopback),
    }
}

fn validate_ipv4(v4: Ipv4Addr, original: IpAddr, allow_loopback: bool) -> Result<(), SsrfError> {
    let octets = v4.octets();
    if v4.is_loopback() {
        if allow_loopback {
            return Ok(());
        }
        return Err(SsrfError::BlockedIp {
            ip: original,
            reason: "loopback_127_0_0_0_8",
        });
    }
    if octets[0] == 0 {
        return Err(SsrfError::BlockedIp {
            ip: original,
            reason: "unspecified_0_0_0_0_8",
        });
    }
    if v4.is_private() {
        return Err(SsrfError::BlockedIp {
            ip: original,
            reason: "rfc1918_private",
        });
    }
    if v4.is_link_local() {
        return Err(SsrfError::BlockedIp {
            ip: original,
            reason: "link_local_169_254_0_0_16",
        });
    }
    // CGNAT 100.64.0.0/10
    if octets[0] == 100 && (octets[1] & 0b1100_0000) == 64 {
        return Err(SsrfError::BlockedIp {
            ip: original,
            reason: "cgnat_100_64_0_0_10",
        });
    }
    // IETF Protocol Assignments 192.0.0.0/24
    if octets[0] == 192 && octets[1] == 0 && octets[2] == 0 {
        return Err(SsrfError::BlockedIp {
            ip: original,
            reason: "ietf_protocol_192_0_0_0_24",
        });
    }
    // Deprecated 6to4 Relay Anycast 192.88.99.0/24
    if octets[0] == 192 && octets[1] == 88 && octets[2] == 99 {
        return Err(SsrfError::BlockedIp {
            ip: original,
            reason: "deprecated_6to4_relay_192_88_99_0_24",
        });
    }
    // Documentation ranges: TEST-NET-1 (192.0.2.0/24), TEST-NET-2 (198.51.100.0/24), TEST-NET-3 (203.0.113.0/24)
    if (octets[0] == 192 && octets[1] == 0 && octets[2] == 2)
        || (octets[0] == 198 && octets[1] == 51 && octets[2] == 100)
        || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113)
    {
        return Err(SsrfError::BlockedIp {
            ip: original,
            reason: "documentation_range",
        });
    }
    // Benchmarking 198.18.0.0/15
    if octets[0] == 198 && (octets[1] & 0b1111_1110) == 18 {
        return Err(SsrfError::BlockedIp {
            ip: original,
            reason: "benchmarking_198_18_0_0_15",
        });
    }
    if v4.is_multicast() {
        return Err(SsrfError::BlockedIp {
            ip: original,
            reason: "multicast_224_0_0_0_4",
        });
    }
    // Reserved / Broadcast 240.0.0.0/4 (includes 255.255.255.255)
    if octets[0] >= 240 {
        return Err(SsrfError::BlockedIp {
            ip: original,
            reason: "reserved_or_broadcast_240_0_0_0_4",
        });
    }
    Ok(())
}

/// Strict IANA Global Unicast (`2000::/3`) allowlist for IPv6 addresses.
fn validate_ipv6(v6: Ipv6Addr, allow_loopback: bool) -> Result<(), SsrfError> {
    let ip = IpAddr::V6(v6);

    // 1. Unwrap IPv4-mapped IPv6 (::ffff:a.b.c.d)
    if let Some(mapped_v4) = v6.to_ipv4_mapped() {
        return validate_ipv4(mapped_v4, ip, allow_loopback);
    }

    // 2. Explicit loopback check
    if v6.is_loopback() {
        if allow_loopback {
            return Ok(());
        }
        return Err(SsrfError::BlockedIp {
            ip,
            reason: "ipv6_loopback",
        });
    }

    let segs = v6.segments();

    // 3. Strict IANA Global Unicast 2000::/3 allowlist.
    // Immediately blocks ::, ::ffff:0:0/96 (IPv4-translated), 64:ff9b::, 100::/64,
    // 5f00::/16 (SRv6), fc00::/7 (ULA), fe80::/10 (link-local), fec0::/10, ff00::/8, etc.
    if (segs[0] & 0xe000) != 0x2000 {
        return Err(SsrfError::BlockedIp {
            ip,
            reason: "ipv6_not_global_unicast_2000_3",
        });
    }

    // 4. Reject special-purpose sub-allocations inside 2000::/3:
    //    - 2001::/23 (IETF protocol assignments, Teredo 2001::/32, benchmarking 2001:2::/48, ORCHIDv2 2001:20::/28)
    if segs[0] == 0x2001 && (segs[1] & 0xfe00) == 0x0000 {
        return Err(SsrfError::BlockedIp {
            ip,
            reason: "ipv6_ietf_protocol_2001_23",
        });
    }
    //    - 2001:db8::/32 (Documentation)
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return Err(SsrfError::BlockedIp {
            ip,
            reason: "ipv6_documentation_2001_db8_32",
        });
    }
    //    - 2002::/16 (6to4 - embeds arbitrary IPv4)
    if segs[0] == 0x2002 {
        return Err(SsrfError::BlockedIp {
            ip,
            reason: "ipv6_6to4_2002_16",
        });
    }
    //    - 3fff::/20 (RFC 9637 Documentation)
    if segs[0] == 0x3fff && (segs[1] & 0xf000) == 0x0000 {
        return Err(SsrfError::BlockedIp {
            ip,
            reason: "ipv6_documentation_3fff_20",
        });
    }

    Ok(())
}

/// Normalizes and validates host syntax prior to DNS lookup in public mode.
pub fn validate_public_hostname(host: &str) -> Result<(), SsrfError> {
    let lower = host.trim().to_ascii_lowercase();
    let stripped = lower.trim_end_matches('.');
    if stripped.is_empty() || stripped == "localhost" {
        return Err(SsrfError::InternalHostForbidden);
    }
    // If it parses as an IP literal, validate_ip will enforce global unicast rules directly.
    if stripped.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    // Reject single-label / dotless hostnames (e.g., "redis", "postgres", "metadata")
    if !stripped.contains('.') {
        return Err(SsrfError::InternalHostForbidden);
    }
    for suffix in BLOCKED_INTERNAL_SUFFIXES {
        if stripped.ends_with(suffix) {
            return Err(SsrfError::InternalHostForbidden);
        }
    }
    Ok(())
}

/// Extracts a normalized target host identifier for rate-limiting before DNS lookup.
pub fn extract_normalized_host(raw_url: &str) -> Result<String, SsrfError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 || trimmed.chars().any(|c| c.is_control()) {
        return Err(SsrfError::InvalidUrl("empty_or_malformed_url".to_string()));
    }
    let url = Url::parse(trimmed).map_err(|e| SsrfError::InvalidUrl(e.to_string()))?;
    let host_str = url.host_str().ok_or(SsrfError::MissingHost)?;
    let unbracketed = host_str
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host_str);
    Ok(unbracketed.trim_end_matches('.').to_ascii_lowercase())
}

/// Resolves DNS upfront (with bounded 3s timeout), validates EVERY returned IP against SSRF rules,
/// and builds a pinned reqwest Client (`resolve_to_addrs`, `redirect::Policy::none`, rustls-tls,
/// strict timeout) so DNS rebinding cannot bypass IP validation.
pub async fn resolve_and_pin(raw_url: &str, policy: &SsrfPolicy) -> Result<PinnedTarget, SsrfError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 || trimmed.chars().any(|c| c.is_control()) {
        return Err(SsrfError::InvalidUrl("empty_or_malformed_url".to_string()));
    }

    let url = Url::parse(trimmed).map_err(|e| SsrfError::InvalidUrl(e.to_string()))?;

    if !url.username().is_empty() || url.password().is_some() {
        return Err(SsrfError::EmbeddedCredentials);
    }

    let allow_loopback = if policy.public_web_mode {
        false
    } else {
        policy.allow_loopback
    };

    let scheme = url.scheme();
    let is_http = match scheme {
        "https" => false,
        "http" if allow_loopback => true,
        other => return Err(SsrfError::DisallowedScheme(other.to_string())),
    };

    let host_str = url.host_str().ok_or(SsrfError::MissingHost)?.to_string();
    let port = url
        .port_or_known_default()
        .ok_or_else(|| SsrfError::InvalidUrl("missing_port".to_string()))?;

    if policy.public_web_mode {
        if port != 443 {
            return Err(SsrfError::DisallowedPort(port));
        }
        if url.query().is_some() || url.fragment().is_some() {
            return Err(SsrfError::QueryOrFragmentForbidden);
        }
    }

    let unbracketed_host = host_str
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&host_str)
        .to_string();

    if policy.public_web_mode {
        validate_public_hostname(&unbracketed_host)?;
    }

    let resolved_addrs: Vec<SocketAddr> = if let Ok(literal_ip) = unbracketed_host.parse::<IpAddr>()
    {
        vec![SocketAddr::new(literal_ip, port)]
    } else {
        tokio::time::timeout(
            Duration::from_secs(DNS_LOOKUP_TIMEOUT_SECS),
            lookup_host((unbracketed_host.as_str(), port)),
        )
        .await
        .map_err(|_| SsrfError::DnsTimeout)?
        .map_err(|e| SsrfError::DnsResolutionFailed(e.to_string()))?
        .collect()
    };

    if resolved_addrs.is_empty() {
        return Err(SsrfError::DnsResolutionFailed(
            "no_ip_records_returned".to_string(),
        ));
    }

    for addr in &resolved_addrs {
        validate_ip(addr.ip(), allow_loopback)?;
        if is_http && !is_loopback_ip(addr.ip()) {
            return Err(SsrfError::DisallowedScheme(
                "http_only_permitted_for_explicit_loopback".to_string(),
            ));
        }
    }

    let mut builder = Client::builder()
        .redirect(redirect::Policy::none())
        .timeout(Duration::from_secs(policy.timeout_secs))
        .connect_timeout(Duration::from_secs(policy.timeout_secs.min(4)))
        .use_rustls_tls()
        .no_proxy()
        .user_agent("pba-mcp-shield/0.1.0");

    // Pin the exact validated SocketAddrs to prevent DNS rebinding between check and connect.
    if unbracketed_host.parse::<IpAddr>().is_err() {
        builder = builder.resolve_to_addrs(&unbracketed_host, &resolved_addrs);
    }

    let client = builder
        .build()
        .map_err(|e| SsrfError::ClientBuild(e.to_string()))?;

    let mut origin_url = url.clone();
    origin_url.set_path("/");
    origin_url.set_query(None);
    origin_url.set_fragment(None);

    Ok(PinnedTarget {
        url,
        origin_url,
        host: unbracketed_host,
        port,
        pinned_addrs: resolved_addrs,
        client,
        max_response_bytes: policy.max_response_bytes,
    })
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// Streams a response body up to `max_bytes`, failing closed if exceeded.
pub async fn read_bounded_response(
    mut response: Response,
    max_bytes: usize,
) -> Result<Vec<u8>, SsrfError> {
    if let Some(len) = response.content_length() {
        if len > max_bytes as u64 {
            return Err(SsrfError::ResponseTooLarge(max_bytes));
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| SsrfError::ReadFailed(e.to_string()))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(SsrfError::ResponseTooLarge(max_bytes));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

/// Redacts query strings and fragments from a URL before placing it in reports or logs.
pub fn redact_url_for_report(url: &Url) -> String {
    let mut cleaned = url.clone();
    let _ = cleaned.set_username("");
    let _ = cleaned.set_password(None);
    cleaned.set_query(None);
    cleaned.set_fragment(None);
    cleaned.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_all_non_global_ipv4_and_ipv6_ranges_including_b3_regressions() {
        let blocked = [
            "127.0.0.1",
            "127.255.255.254",
            "169.254.169.254",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "192.0.2.1",
            "192.88.99.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "::ffff:0:127.0.0.1",
            "::ffff:0:169.254.169.254",
            "fe80::1",
            "fc00::1",
            "fd12:3456:789a::1",
            "ff02::1",
            "2001:db8::1",
            "2001:20::1",
            "2002:7f00:0001::1",
            "3fff::1",
            "5f00::1",
            "100::1",
            "64:ff9b::127.0.0.1",
        ];
        for addr_str in blocked {
            let ip: IpAddr = addr_str.parse().expect("valid ip literal");
            assert!(
                validate_ip(ip, false).is_err(),
                "expected {addr_str} to be blocked under strict public policy"
            );
        }
    }

    #[test]
    fn allows_global_public_ips_and_explicit_loopback_only() {
        let public_v4: IpAddr = "93.184.216.34".parse().unwrap();
        let public_v6: IpAddr = "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap();
        assert!(validate_ip(public_v4, false).is_ok());
        assert!(validate_ip(public_v6, false).is_ok());

        let loopback_v4: IpAddr = "127.0.0.1".parse().unwrap();
        let loopback_v6: IpAddr = "::1".parse().unwrap();
        let mapped_loopback: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        assert!(validate_ip(loopback_v4, false).is_err());
        assert!(validate_ip(loopback_v4, true).is_ok());
        assert!(validate_ip(loopback_v6, true).is_ok());
        assert!(validate_ip(mapped_loopback, true).is_ok());

        // Even with allow_loopback=true, cloud metadata, RFC1918, and IPv4-translated remain blocked
        for blocked_even_in_loopback in ["169.254.169.254", "10.0.0.1", "::ffff:0:127.0.0.1", "3fff::1"]
        {
            let ip: IpAddr = blocked_even_in_loopback.parse().unwrap();
            assert!(validate_ip(ip, true).is_err());
        }
    }

    #[tokio::test]
    async fn resolve_and_pin_enforces_b2_and_b3_public_mode_controls() {
        let strict = SsrfPolicy::strict_public();
        for bad in [
            "http://example.com/mcp",
            "https://127.0.0.1/mcp",
            "https://169.254.169.254/latest/meta-data/",
            "https://[::1]/mcp",
            "https://[::ffff:127.0.0.1]/mcp",
            "https://[::ffff:0:127.0.0.1]/mcp",
            "https://[::ffff:0:169.254.169.254]/mcp",
            "https://[3fff::1]/mcp",
            "https://[5f00::1]/mcp",
            "https://[2001:20::1]/mcp",
            "https://192.88.99.1/mcp",
            "https://10.0.0.1/mcp",
            "https://0177.0.0.1/mcp",
            "https://2130706433/mcp",
            "https://0x7f000001/mcp",
            "https://93.184.216.34:8443/mcp",
            "https://93.184.216.34/mcp?token=secret",
            "https://93.184.216.34/mcp#frag",
            "https://intranet/mcp",
            "https://db.internal/mcp",
            "https://printer.local/mcp",
            "https://api.localhost/mcp",
            "https://nas.lan/mcp",
            "https://router.home.arpa/mcp",
            "https://vault.svc/mcp",
            "https://api.default.svc.cluster.local/mcp",
            "https://user:pass@93.184.216.34/mcp",
            "file:///etc/passwd",
        ] {
            let err = resolve_and_pin(bad, &strict)
                .await
                .err()
                .unwrap_or_else(|| panic!("expected SSRF/public-mode rejection for {bad}"));
            // Safe public code must never leak raw IP addresses
            let code = err.safe_public_error_code();
            assert!(!code.contains("127.0.0.1") && !code.contains("169.254"));
        }

        // Public global IP on port 443 with no query/fragment succeeds resolution
        assert!(resolve_and_pin("https://93.184.216.34/mcp", &strict)
            .await
            .is_ok());

        // CLI allow_loopback permits http://127.0.0.1:<port> and custom ports, still rejects http://public
        let cli_loop = SsrfPolicy::cli(true, 5);
        assert!(resolve_and_pin("http://127.0.0.1:18999/mcp", &cli_loop)
            .await
            .is_ok());
        assert!(resolve_and_pin("http://93.184.216.34/mcp", &cli_loop)
            .await
            .is_err());
    }
}

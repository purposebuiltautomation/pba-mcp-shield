use anyhow::{bail, Result};
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::OnceLock;
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};

pub const LICENSE_SCHEMA_VERSION: &str = "pba.commercial.license.v1";
pub const CRL_SCHEMA_VERSION: &str = "pba.license.revocation_list.v1";
pub const SIGNATURE_ALG_ED25519: &str = "ed25519";
pub const MAX_PAYLOAD_BYTES: usize = 64 * 1024;
pub const MAX_CRL_PAYLOAD_BYTES: usize = 512 * 1024;
pub const MAX_CLOCK_SKEW_SECS: i64 = 5 * 60;
pub const MAX_PILOT_DAYS: i64 = 30;

// RFC 8410 Ed25519 SubjectPublicKeyInfo ASN.1 DER header (12 bytes + 32-byte raw key = 44 bytes)
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CommercialLicense {
    pub schema_version: String,
    pub license_id: String,
    pub key_id: String,
    pub product: String,
    pub tier: String,
    pub customer_name: String,
    pub tenant_id: String,
    pub subscription_status: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stripe_customer_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stripe_subscription_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stripe_price_id: String,
    pub max_tenants: i64,
    pub max_assets: i64,
    pub features: Vec<String>,
    pub issued_at_utc: String,
    pub period_end_utc: String,
    pub expires_at_utc: String,
    pub grace_days: i64,
    pub read_only_on_expiry: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pilot_reason: String,
    pub signature_alg: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RevocationEntry {
    pub license_id: String,
    pub tenant_id: String,
    pub product: String,
    pub revoked_at_utc: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RevocationList {
    pub schema_version: String,
    pub crl_id: String,
    pub key_id: String,
    pub sequence_number: i64,
    pub issued_at_utc: String,
    pub next_update_utc: String,
    pub revoked: Vec<RevocationEntry>,
    pub signature_alg: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationResult {
    pub valid: bool,
    pub effective_mode: String,
    pub reason: String,
    pub in_grace_period: bool,
    pub read_only_fallback: bool,
    pub revoked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revocation_reason: Option<String>,
    pub crl_checked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crl_sequence: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub license: Option<CommercialLicense>,
}

impl VerificationResult {
    fn invalid(reason: impl Into<String>) -> Self {
        Self {
            valid: false,
            effective_mode: "invalid".to_string(),
            reason: reason.into(),
            in_grace_period: false,
            read_only_fallback: false,
            revoked: false,
            revocation_reason: None,
            crl_checked: false,
            crl_sequence: None,
            license: None,
        }
    }
}

/// Parses an Ed25519 public key from PKIX PEM, 64-char hex, or base64 (matching internal/licensing/crypto.go).
pub fn parse_public_key(raw: &str) -> Result<VerifyingKey> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("ed25519_public_key_missing");
    }

    if trimmed.contains("BEGIN") {
        let mut b64 = String::new();
        let mut inside = false;
        for line in trimmed.lines() {
            let l = line.trim();
            if l == "-----BEGIN PUBLIC KEY-----" {
                inside = true;
                continue;
            }
            if l == "-----END PUBLIC KEY-----" {
                break;
            }
            if inside {
                b64.push_str(l);
            }
        }
        let der = BASE64_STD
            .decode(b64.as_bytes())
            .map_err(|_| anyhow::anyhow!("invalid_public_key_pem"))?;
        if der.len() != 44 || der[..12] != ED25519_SPKI_PREFIX {
            bail!("public_key_not_ed25519");
        }
        let key_bytes: [u8; 32] = der[12..44]
            .try_into()
            .map_err(|_| anyhow::anyhow!("public_key_not_ed25519"))?;
        return VerifyingKey::from_bytes(&key_bytes)
            .map_err(|_| anyhow::anyhow!("invalid_public_key_pkix"));
    }

    if let Ok(bytes) = hex::decode(trimmed) {
        if bytes.len() == 32 {
            let key_bytes: [u8; 32] = bytes.try_into().expect("32 bytes");
            return VerifyingKey::from_bytes(&key_bytes)
                .map_err(|_| anyhow::anyhow!("invalid_ed25519_public_key"));
        }
    }

    if let Ok(bytes) = BASE64_STD.decode(trimmed.as_bytes()) {
        if bytes.len() == 32 {
            let key_bytes: [u8; 32] = bytes.try_into().expect("32 bytes");
            return VerifyingKey::from_bytes(&key_bytes)
                .map_err(|_| anyhow::anyhow!("invalid_ed25519_public_key"));
        }
    }

    bail!("unsupported_ed25519_public_key_format")
}

/// Parses a JSON object key ring, comma-separated `keyId=hexOrB64`, or single key with default_key_id.
pub fn parse_public_key_ring(
    raw: &str,
    default_key_id: &str,
) -> Result<HashMap<String, VerifyingKey>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("public_key_ring_empty");
    }

    let mut ring = HashMap::new();
    if trimmed.starts_with('{') {
        let map: HashMap<String, String> =
            serde_json::from_str(trimmed).map_err(|_| anyhow::anyhow!("invalid_public_key_ring_json"))?;
        if map.is_empty() || map.len() > 32 {
            bail!("invalid_public_key_ring_size");
        }
        for (k, v) in map {
            if !is_valid_key_id(&k) {
                bail!("invalid_key_id");
            }
            ring.insert(k, parse_public_key(&v)?);
        }
        return Ok(ring);
    }

    // W4: Try parsing as a single raw key (hex, PEM, or Base64 ending in '=') before splitting on '='
    if !trimmed.starts_with('{') && !trimmed.contains(',') {
        if let Ok(single_key) = parse_public_key(trimmed) {
            if !is_valid_key_id(default_key_id) {
                bail!("invalid_key_id");
            }
            ring.insert(default_key_id.to_string(), single_key);
            return Ok(ring);
        }
    }

    if trimmed.contains('=') && !trimmed.contains("BEGIN") {
        for item in trimmed.split(',') {
            let part = item.trim();
            if part.is_empty() {
                continue;
            }
            let (k, v) = part
                .split_once('=')
                .ok_or_else(|| anyhow::anyhow!("invalid_public_key_ring_entry"))?;
            let key_id = k.trim();
            if !is_valid_key_id(key_id) {
                bail!("invalid_key_id");
            }
            ring.insert(key_id.to_string(), parse_public_key(v)?);
        }
        if ring.is_empty() {
            bail!("public_key_ring_empty");
        }
        return Ok(ring);
    }

    if !is_valid_key_id(default_key_id) {
        bail!("invalid_key_id");
    }
    ring.insert(default_key_id.to_string(), parse_public_key(trimmed)?);
    Ok(ring)
}

/// Builds RFC 8785 JCS canonical JSON bytes over all unsigned license fields,
/// matching `canonicalLicenseSigningBytes` in `internal/licensing/crypto.go`.
pub fn canonical_license_signing_bytes(lic: &CommercialLicense) -> Result<Vec<u8>> {
    let mut map = Map::new();
    map.insert("schemaVersion".to_string(), json!(lic.schema_version));
    map.insert("licenseId".to_string(), json!(lic.license_id));
    map.insert("keyId".to_string(), json!(lic.key_id));
    map.insert("product".to_string(), json!(lic.product));
    map.insert("tier".to_string(), json!(lic.tier));
    map.insert("customerName".to_string(), json!(lic.customer_name));
    map.insert("tenantId".to_string(), json!(lic.tenant_id));
    map.insert(
        "subscriptionStatus".to_string(),
        json!(lic.subscription_status),
    );
    map.insert("maxTenants".to_string(), json!(lic.max_tenants));
    map.insert("maxAssets".to_string(), json!(lic.max_assets));
    map.insert("features".to_string(), json!(lic.features));
    map.insert("issuedAtUtc".to_string(), json!(lic.issued_at_utc));
    map.insert("periodEndUtc".to_string(), json!(lic.period_end_utc));
    map.insert("expiresAtUtc".to_string(), json!(lic.expires_at_utc));
    map.insert("graceDays".to_string(), json!(lic.grace_days));
    map.insert("readOnlyOnExpiry".to_string(), json!(lic.read_only_on_expiry));
    map.insert("signatureAlg".to_string(), json!(lic.signature_alg));
    if !lic.stripe_customer_id.is_empty() {
        map.insert("stripeCustomerId".to_string(), json!(lic.stripe_customer_id));
    }
    if !lic.stripe_subscription_id.is_empty() {
        map.insert(
            "stripeSubscriptionId".to_string(),
            json!(lic.stripe_subscription_id),
        );
    }
    if !lic.stripe_price_id.is_empty() {
        map.insert("stripePriceId".to_string(), json!(lic.stripe_price_id));
    }
    if !lic.pilot_reason.is_empty() {
        map.insert("pilotReason".to_string(), json!(lic.pilot_reason));
    }
    Ok(format_jcs(&Value::Object(map))?.into_bytes())
}

/// Builds RFC 8785 JCS canonical JSON bytes over all unsigned CRL fields,
/// matching `canonicalCRLSigningBytes` in `internal/licensing/crypto.go`.
pub fn canonical_crl_signing_bytes(crl: &RevocationList) -> Result<Vec<u8>> {
    let entries: Vec<Value> = crl
        .revoked
        .iter()
        .map(|entry| {
            json!({
                "licenseId": entry.license_id,
                "tenantId": entry.tenant_id,
                "product": entry.product,
                "revokedAtUtc": entry.revoked_at_utc,
                "reason": entry.reason,
            })
        })
        .collect();
    let mut map = Map::new();
    map.insert("schemaVersion".to_string(), json!(crl.schema_version));
    map.insert("crlId".to_string(), json!(crl.crl_id));
    map.insert("keyId".to_string(), json!(crl.key_id));
    map.insert("sequenceNumber".to_string(), json!(crl.sequence_number));
    map.insert("issuedAtUtc".to_string(), json!(crl.issued_at_utc));
    map.insert("nextUpdateUtc".to_string(), json!(crl.next_update_utc));
    map.insert("revoked".to_string(), Value::Array(entries));
    map.insert("signatureAlg".to_string(), json!(crl.signature_alg));
    Ok(format_jcs(&Value::Object(map))?.into_bytes())
}

/// RFC 8785 JCS formatter (UTF-16 code unit key ordering, UTF-8 unescaped non-control chars,
/// compact separators, exact integer/boolean formatting).
fn format_jcs(value: &Value) -> Result<String> {
    let mut out = String::new();
    write_jcs(value, &mut out)?;
    Ok(out)
}

fn write_jcs(value: &Value, out: &mut String) -> Result<()> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    bail!("non_finite_jcs_number");
                }
                out.push_str(&n.to_string());
            }
        }
        Value::String(s) => write_jcs_string(s, out),
        Value::Array(arr) => {
            out.push('[');
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_jcs(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            // RFC 8785 sorts keys by UTF-16 code unit sequence
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_jcs_string(k, out);
                out.push(':');
                write_jcs(v, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_jcs_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

pub fn verify_revocation_list(
    raw_json: &[u8],
    pub_keys: &HashMap<String, VerifyingKey>,
    min_sequence: i64,
    now: OffsetDateTime,
) -> Result<RevocationList> {
    if pub_keys.is_empty() {
        bail!("public_key_ring_missing");
    }
    if raw_json.is_empty() || raw_json.len() > MAX_CRL_PAYLOAD_BYTES {
        bail!("crl_payload_invalid");
    }
    let crl: RevocationList =
        serde_json::from_slice(raw_json).map_err(|_| anyhow::anyhow!("crl_schema_invalid"))?;
    validate_crl_fields(&crl)?;
    if !is_sig_hex(&crl.signature_hex) {
        bail!("crl_signature_malformed");
    }
    let vk = pub_keys
        .get(&crl.key_id)
        .ok_or_else(|| anyhow::anyhow!("unknown_crl_key_id"))?;
    let sig_bytes = hex::decode(&crl.signature_hex).map_err(|_| anyhow::anyhow!("crl_signature_malformed"))?;
    let sig = Signature::from_slice(&sig_bytes).map_err(|_| anyhow::anyhow!("crl_signature_malformed"))?;
    let msg = canonical_crl_signing_bytes(&crl)?;
    if vk.verify_strict(&msg, &sig).is_err() {
        bail!("crl_signature_invalid");
    }
    if min_sequence > 0 && crl.sequence_number < min_sequence {
        bail!("crl_sequence_rollback");
    }
    let issued_at = OffsetDateTime::parse(&crl.issued_at_utc, &Rfc3339)?;
    let next_update = OffsetDateTime::parse(&crl.next_update_utc, &Rfc3339)?;
    let skew = Duration::seconds(MAX_CLOCK_SKEW_SECS);
    if now + skew < issued_at {
        bail!("crl_not_yet_valid");
    }
    if now > next_update + skew {
        bail!("crl_expired");
    }
    Ok(crl)
}

pub fn verify_license(
    raw_json: &[u8],
    pub_keys: &HashMap<String, VerifyingKey>,
    crl_raw_json: Option<&[u8]>,
    expected_product: Option<&str>,
    min_crl_sequence: i64,
    now: OffsetDateTime,
) -> VerificationResult {
    if pub_keys.is_empty() {
        return VerificationResult::invalid("license_public_key_missing");
    }
    if raw_json.is_empty() || raw_json.len() > MAX_PAYLOAD_BYTES {
        return VerificationResult::invalid("license_payload_invalid");
    }

    let lic: CommercialLicense = match serde_json::from_slice(raw_json) {
        Ok(l) => l,
        Err(_) => return VerificationResult::invalid("license_schema_invalid"),
    };

    if let Err(err) = validate_license_fields(&lic) {
        return VerificationResult::invalid(err.to_string());
    }
    if !is_sig_hex(&lic.signature_hex) {
        return VerificationResult::invalid("license_signature_malformed");
    }
    let Some(vk) = pub_keys.get(&lic.key_id) else {
        return VerificationResult::invalid("unknown_license_key_id");
    };
    let Ok(sig_bytes) = hex::decode(&lic.signature_hex) else {
        return VerificationResult::invalid("license_signature_malformed");
    };
    let Ok(sig) = Signature::from_slice(&sig_bytes) else {
        return VerificationResult::invalid("license_signature_malformed");
    };
    let Ok(msg) = canonical_license_signing_bytes(&lic) else {
        return VerificationResult::invalid("license_canonicalization_failed");
    };
    if vk.verify_strict(&msg, &sig).is_err() {
        return VerificationResult::invalid("license_signature_invalid");
    }
    if let Some(prod) = expected_product {
        if !prod.is_empty() && lic.product != prod {
            return VerificationResult::invalid("license_product_mismatch");
        }
    }

    let mut crl_checked = false;
    let mut crl_sequence: Option<i64> = None;
    if let Some(crl_bytes) = crl_raw_json {
        if !crl_bytes.iter().all(|b| b.is_ascii_whitespace()) {
            match verify_revocation_list(crl_bytes, pub_keys, min_crl_sequence, now) {
                Ok(crl) => {
                    crl_checked = true;
                    crl_sequence = Some(crl.sequence_number);
                    if let Some(entry) = crl.revoked.iter().find(|e| e.license_id == lic.license_id)
                    {
                        return VerificationResult {
                            valid: false,
                            effective_mode: "revoked".to_string(),
                            reason: "license_revoked".to_string(),
                            in_grace_period: false,
                            read_only_fallback: false,
                            revoked: true,
                            revocation_reason: Some(entry.reason.clone()),
                            crl_checked: true,
                            crl_sequence,
                            license: Some(lic),
                        };
                    }
                }
                Err(err) => return VerificationResult::invalid(err.to_string()),
            }
        }
    }

    let issued_at = OffsetDateTime::parse(&lic.issued_at_utc, &Rfc3339).expect("validated");
    let period_end = OffsetDateTime::parse(&lic.period_end_utc, &Rfc3339).expect("validated");
    let expires_at = OffsetDateTime::parse(&lic.expires_at_utc, &Rfc3339).expect("validated");
    let skew = Duration::seconds(MAX_CLOCK_SKEW_SECS);

    if now + skew < issued_at {
        return VerificationResult {
            valid: false,
            effective_mode: "invalid".to_string(),
            reason: "license_not_yet_valid".to_string(),
            in_grace_period: false,
            read_only_fallback: false,
            revoked: false,
            revocation_reason: None,
            crl_checked,
            crl_sequence,
            license: Some(lic),
        };
    }

    if now > expires_at {
        if lic.read_only_on_expiry
            && lic.tier != "pilot"
            && lic.subscription_status != "pilot_active"
        {
            return VerificationResult {
                valid: false,
                effective_mode: "read_only_expired".to_string(),
                reason: "license_expired_read_only".to_string(),
                in_grace_period: false,
                read_only_fallback: true,
                revoked: false,
                revocation_reason: None,
                crl_checked,
                crl_sequence,
                license: Some(lic),
            };
        }
        return VerificationResult {
            valid: false,
            effective_mode: "invalid".to_string(),
            reason: "license_expired".to_string(),
            in_grace_period: false,
            read_only_fallback: false,
            revoked: false,
            revocation_reason: None,
            crl_checked,
            crl_sequence,
            license: Some(lic),
        };
    }

    if now > period_end {
        return VerificationResult {
            valid: true,
            effective_mode: "grace".to_string(),
            reason: "license_in_grace_period".to_string(),
            in_grace_period: true,
            read_only_fallback: false,
            revoked: false,
            revocation_reason: None,
            crl_checked,
            crl_sequence,
            license: Some(lic),
        };
    }

    VerificationResult {
        valid: true,
        effective_mode: "active".to_string(),
        reason: "ok".to_string(),
        in_grace_period: false,
        read_only_fallback: false,
        revoked: false,
        revocation_reason: None,
        crl_checked,
        crl_sequence,
        license: Some(lic),
    }
}

fn validate_license_fields(lic: &CommercialLicense) -> Result<()> {
    if lic.schema_version != LICENSE_SCHEMA_VERSION {
        bail!("unsupported_license_schema");
    }
    if !is_valid_license_id(&lic.license_id) {
        bail!("invalid_license_id");
    }
    if !is_valid_key_id(&lic.key_id) {
        bail!("invalid_key_id");
    }
    if !is_valid_product(&lic.product) {
        bail!("unsupported_license_product");
    }
    if !is_valid_tier(&lic.tier) {
        bail!("unsupported_license_tier");
    }
    let cname = lic.customer_name.trim();
    if cname.is_empty() || cname.len() > 160 {
        bail!("invalid_customer_name");
    }
    if !is_valid_tenant_id(&lic.tenant_id) {
        bail!("invalid_license_tenant_id");
    }
    if !matches!(
        lic.subscription_status.as_str(),
        "paid_active" | "pilot_active" | "past_due"
    ) {
        bail!("invalid_subscription_status");
    }
    if !lic.stripe_customer_id.is_empty() && !is_stripe_cus(&lic.stripe_customer_id) {
        bail!("invalid_stripe_customer_id");
    }
    if !lic.stripe_subscription_id.is_empty() && !is_stripe_sub(&lic.stripe_subscription_id) {
        bail!("invalid_stripe_subscription_id");
    }
    if !lic.stripe_price_id.is_empty() && !is_stripe_price(&lic.stripe_price_id) {
        bail!("invalid_stripe_price_id");
    }
    if !(1..=10_000).contains(&lic.max_tenants) {
        bail!("invalid_max_tenants");
    }
    if !(1..=1_000_000).contains(&lic.max_assets) {
        bail!("invalid_max_assets");
    }
    if lic.features.is_empty() || lic.features.len() > 64 {
        bail!("invalid_license_features");
    }
    let mut seen = HashSet::new();
    for f in &lic.features {
        if !is_valid_feature(f) {
            bail!("invalid_license_feature_name");
        }
        if !seen.insert(f.as_str()) {
            bail!("duplicate_license_feature");
        }
    }
    let issued_at = OffsetDateTime::parse(&lic.issued_at_utc, &Rfc3339)
        .map_err(|_| anyhow::anyhow!("invalid_issued_at"))?;
    let period_end = OffsetDateTime::parse(&lic.period_end_utc, &Rfc3339)
        .map_err(|_| anyhow::anyhow!("invalid_period_end"))?;
    let expires_at = OffsetDateTime::parse(&lic.expires_at_utc, &Rfc3339)
        .map_err(|_| anyhow::anyhow!("invalid_expires_at"))?;
    if period_end < issued_at || expires_at < period_end {
        bail!("invalid_license_window");
    }
    if !(0..=30).contains(&lic.grace_days) {
        bail!("invalid_grace_days");
    }
    if lic.pilot_reason.len() > 240 {
        bail!("invalid_pilot_reason");
    }
    let is_pilot = lic.tier == "pilot" || lic.subscription_status == "pilot_active";
    if is_pilot {
        if lic.pilot_reason.trim().is_empty() {
            bail!("pilot_reason_required");
        }
        if lic.grace_days != 0 {
            bail!("pilot_grace_not_allowed");
        }
        if expires_at - issued_at > Duration::days(MAX_PILOT_DAYS) {
            bail!("pilot_duration_exceeds_30_days");
        }
        if lic.read_only_on_expiry {
            bail!("pilot_read_only_expiry_not_allowed");
        }
    }
    if lic.signature_alg != SIGNATURE_ALG_ED25519 {
        bail!("unsupported_license_signature_alg");
    }
    Ok(())
}

fn validate_crl_fields(crl: &RevocationList) -> Result<()> {
    if crl.schema_version != CRL_SCHEMA_VERSION {
        bail!("unsupported_crl_schema");
    }
    if !is_valid_crl_id(&crl.crl_id) {
        bail!("invalid_crl_id");
    }
    if !is_valid_key_id(&crl.key_id) {
        bail!("invalid_crl_key_id");
    }
    if crl.sequence_number < 1 {
        bail!("invalid_crl_sequence");
    }
    let issued_at = OffsetDateTime::parse(&crl.issued_at_utc, &Rfc3339)
        .map_err(|_| anyhow::anyhow!("invalid_crl_issued_at"))?;
    let next_update = OffsetDateTime::parse(&crl.next_update_utc, &Rfc3339)
        .map_err(|_| anyhow::anyhow!("invalid_crl_next_update"))?;
    if next_update < issued_at {
        bail!("invalid_crl_window");
    }
    if crl.revoked.len() > 10_000 {
        bail!("crl_entries_limit_exceeded");
    }
    for entry in &crl.revoked {
        if !is_valid_license_id(&entry.license_id) {
            bail!("invalid_crl_license_id");
        }
        if !is_valid_tenant_id(&entry.tenant_id) {
            bail!("invalid_crl_tenant_id");
        }
        if !is_valid_product(&entry.product) {
            bail!("invalid_crl_product");
        }
        OffsetDateTime::parse(&entry.revoked_at_utc, &Rfc3339)
            .map_err(|_| anyhow::anyhow!("invalid_crl_revoked_at"))?;
        if !matches!(
            entry.reason.as_str(),
            "subscription_canceled"
                | "payment_default"
                | "chargeback"
                | "abuse"
                | "key_compromise"
                | "superseded"
                | "founder_revoked"
        ) {
            bail!("invalid_crl_reason");
        }
    }
    if crl.signature_alg != SIGNATURE_ALG_ED25519 {
        bail!("unsupported_crl_signature_alg");
    }
    Ok(())
}

fn is_valid_product(p: &str) -> bool {
    matches!(
        p,
        "pqc-workbench"
            | "lantern-stoat"
            | "site-intelligence-pro"
            | "document-delivery"
            | "mcp-shield"
    )
}

fn is_valid_tier(t: &str) -> bool {
    matches!(t, "pilot" | "starter" | "pro" | "enterprise" | "msp" | "federal")
}

fn is_valid_license_id(s: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^lic_[a-z0-9_-]{8,64}$").expect("regex"))
        .is_match(s)
}

fn is_valid_crl_id(s: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^crl_[a-z0-9_-]{8,64}$").expect("regex"))
        .is_match(s)
}

fn is_valid_key_id(s: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z0-9][a-z0-9._-]{1,62}$").expect("regex"))
        .is_match(s)
}

fn is_valid_tenant_id(s: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z][a-z0-9_-]{1,62}$").expect("regex"))
        .is_match(s)
}

fn is_valid_feature(s: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z][a-z0-9_-]{1,63}$").expect("regex"))
        .is_match(s)
}

fn is_sig_hex(s: &str) -> bool {
    s.len() == 128 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_stripe_cus(s: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^cus_[A-Za-z0-9]{1,120}$").expect("regex"))
        .is_match(s)
}

fn is_stripe_sub(s: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^sub_[A-Za-z0-9]{1,120}$").expect("regex"))
        .is_match(s)
}

fn is_stripe_price(s: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^price_[A-Za-z0-9_-]{1,120}$").expect("regex"))
        .is_match(s)
}

/// Ensures BTreeMap import isn't unused if feature summary helpers are needed.
pub fn summarize_entitlements(lic: &CommercialLicense) -> BTreeMap<String, Value> {
    let mut map = BTreeMap::new();
    map.insert("licenseId".to_string(), json!(lic.license_id));
    map.insert("product".to_string(), json!(lic.product));
    map.insert("tier".to_string(), json!(lic.tier));
    map.insert("tenantId".to_string(), json!(lic.tenant_id));
    map.insert("features".to_string(), json!(lic.features));
    map
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn sign_test_license(mut lic: CommercialLicense, sk: &SigningKey) -> Vec<u8> {
        let msg = canonical_license_signing_bytes(&lic).unwrap();
        let sig = sk.sign(&msg);
        lic.signature_hex = hex::encode(sig.to_bytes());
        serde_json::to_vec_pretty(&lic).unwrap()
    }

    fn sign_test_crl(mut crl: RevocationList, sk: &SigningKey) -> Vec<u8> {
        let msg = canonical_crl_signing_bytes(&crl).unwrap();
        let sig = sk.sign(&msg);
        crl.signature_hex = hex::encode(sig.to_bytes());
        serde_json::to_vec_pretty(&crl).unwrap()
    }

    #[test]
    fn verifies_ed25519_license_active_grace_expired_revoked_and_tamper() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let vk = sk.verifying_key();
        let pub_hex = hex::encode(vk.to_bytes());
        let ring = parse_public_key_ring(&format!("pba-key-v1={pub_hex}"), "pba-key-v1").unwrap();

        // Also test PKIX PEM parsing matches the exact same VerifyingKey
        let mut spki_der = Vec::with_capacity(44);
        spki_der.extend_from_slice(&ED25519_SPKI_PREFIX);
        spki_der.extend_from_slice(vk.as_bytes());
        let pem = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            BASE64_STD.encode(&spki_der)
        );
        assert_eq!(parse_public_key(&pem).unwrap(), vk);

        // W4: Single raw Base64 public key (32 bytes -> 44-char base64 ending in '=') parses via parse_public_key_ring
        let b64_key = BASE64_STD.encode(vk.as_bytes());
        assert!(b64_key.ends_with('='));
        let b64_ring = parse_public_key_ring(&b64_key, "pba-key-v1").unwrap();
        assert_eq!(b64_ring.get("pba-key-v1"), Some(&vk));

        let now = OffsetDateTime::parse("2026-12-27T18:00:00Z", &Rfc3339).unwrap();
        let lic = CommercialLicense {
            schema_version: LICENSE_SCHEMA_VERSION.to_string(),
            license_id: "lic_0123456789abcdef".to_string(),
            key_id: "pba-key-v1".to_string(),
            product: "mcp-shield".to_string(),
            tier: "pro".to_string(),
            customer_name: "Acme Security LLC".to_string(),
            tenant_id: "acme-sec".to_string(),
            subscription_status: "paid_active".to_string(),
            stripe_customer_id: "cus_acme123".to_string(),
            stripe_subscription_id: String::new(),
            stripe_price_id: "price_pba_mcp_shield_team_monthly".to_string(),
            max_tenants: 5,
            max_assets: 2500,
            features: vec![
                "live_dast_scan".to_string(),
                "manifest_audit".to_string(),
                "sarif_export".to_string(),
            ],
            issued_at_utc: "2026-12-27T18:00:00Z".to_string(),
            period_end_utc: "2027-01-26T18:00:00Z".to_string(),
            expires_at_utc: "2027-02-02T18:00:00Z".to_string(),
            grace_days: 7,
            read_only_on_expiry: true,
            pilot_reason: String::new(),
            signature_alg: SIGNATURE_ALG_ED25519.to_string(),
            signature_hex: String::new(),
        };

        let signed_bytes = sign_test_license(lic.clone(), &sk);

        // Active window
        let active = verify_license(
            &signed_bytes,
            &ring,
            None,
            Some("mcp-shield"),
            0,
            now + Duration::days(2),
        );
        assert!(active.valid);
        assert_eq!(active.effective_mode, "active");

        // Grace window
        let grace = verify_license(
            &signed_bytes,
            &ring,
            None,
            Some("mcp-shield"),
            0,
            now + Duration::days(32),
        );
        assert!(grace.valid);
        assert!(grace.in_grace_period);
        assert_eq!(grace.effective_mode, "grace");

        // Expired -> read_only_expired fallback
        let expired = verify_license(
            &signed_bytes,
            &ring,
            None,
            Some("mcp-shield"),
            0,
            now + Duration::days(45),
        );
        assert!(!expired.valid);
        assert!(expired.read_only_fallback);
        assert_eq!(expired.effective_mode, "read_only_expired");

        // Tampered quota fails closed
        let mut tampered: Value = serde_json::from_slice(&signed_bytes).unwrap();
        tampered["maxAssets"] = json!(999999);
        let tampered_res = verify_license(
            &serde_json::to_vec(&tampered).unwrap(),
            &ring,
            None,
            Some("mcp-shield"),
            0,
            now + Duration::hours(1),
        );
        assert!(!tampered_res.valid);
        assert_eq!(tampered_res.reason, "license_signature_invalid");

        // Algorithm downgrade rejected
        tampered["maxAssets"] = json!(2500);
        tampered["signatureAlg"] = json!("hmac-sha256");
        let downgrade = verify_license(
            &serde_json::to_vec(&tampered).unwrap(),
            &ring,
            None,
            Some("mcp-shield"),
            0,
            now + Duration::hours(1),
        );
        assert!(!downgrade.valid);
        assert_eq!(downgrade.reason, "unsupported_license_signature_alg");

        // Unknown field rejected
        let mut extra: Value = serde_json::from_slice(&signed_bytes).unwrap();
        extra["unexpected"] = json!(true);
        let extra_res = verify_license(
            &serde_json::to_vec(&extra).unwrap(),
            &ring,
            None,
            Some("mcp-shield"),
            0,
            now + Duration::hours(1),
        );
        assert!(!extra_res.valid);
        assert_eq!(extra_res.reason, "license_schema_invalid");

        // Signed CRL revocation denies strictly with zero read-only fallback
        let crl = RevocationList {
            schema_version: CRL_SCHEMA_VERSION.to_string(),
            crl_id: "crl_0123456789abcdef".to_string(),
            key_id: "pba-key-v1".to_string(),
            sequence_number: 4,
            issued_at_utc: "2026-12-27T18:00:00Z".to_string(),
            next_update_utc: "2027-01-03T18:00:00Z".to_string(),
            revoked: vec![RevocationEntry {
                license_id: "lic_0123456789abcdef".to_string(),
                tenant_id: "acme-sec".to_string(),
                product: "mcp-shield".to_string(),
                revoked_at_utc: "2026-12-27T19:00:00Z".to_string(),
                reason: "subscription_canceled".to_string(),
            }],
            signature_alg: SIGNATURE_ALG_ED25519.to_string(),
            signature_hex: String::new(),
        };
        let signed_crl = sign_test_crl(crl, &sk);
        let revoked = verify_license(
            &signed_bytes,
            &ring,
            Some(&signed_crl),
            Some("mcp-shield"),
            4,
            now + Duration::hours(2),
        );
        assert!(!revoked.valid);
        assert!(revoked.revoked);
        assert!(!revoked.read_only_fallback);
        assert_eq!(revoked.effective_mode, "revoked");
        assert_eq!(revoked.crl_sequence, Some(4));
    }
}

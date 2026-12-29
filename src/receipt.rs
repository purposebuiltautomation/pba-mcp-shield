use crate::audit_manifest::{detect_secret_or_host_path_leak, AuditReport};
use crate::corpus::RedTeamCorpus;
use anyhow::{bail, Context, Result};
use rand::RngCore;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

pub const RECEIPT_SCHEMA_VERSION: &str = "1.0.0";
pub const RECEIPT_KIND: &str = "AdversarialVerificationReceipt.v1";
pub const RECEIPT_LAYER: &str = "mcp_redteam_dast";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReceiptFinding {
    pub rule_id: String,
    pub severity: String,
    pub target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u64>,
    pub status: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AdversarialVerificationReceipt {
    pub schema_version: String,
    pub receipt_kind: String,
    pub run_id: String,
    pub generated_at_utc: String,
    pub git_commit: String,
    pub layer: String,
    pub verdict: String,
    pub advisory_only: bool,
    pub zero_pii_verified: bool,
    pub checks_executed: usize,
    pub checks_passed: usize,
    pub checks_failed: usize,
    pub findings: Vec<ReceiptFinding>,
    pub metrics: BTreeMap<String, Value>,
    pub evidence_caveats: Vec<String>,
    pub receipt_sha256: String,
}

/// Deterministic compact RFC 8259 ASCII JSON serializer with recursively sorted keys,
/// byte-for-byte compatible with Python's canonical_receipt_json (sort_keys=True, ensure_ascii=True).
pub fn canonical_ascii_json(value: &Value) -> Result<String> {
    let mut out = String::new();
    write_canonical_value(value, &mut out)?;
    Ok(out)
}

fn write_canonical_value(value: &Value, out: &mut String) -> Result<()> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    bail!("non_finite_number_forbidden_in_canonical_json");
                }
            }
            out.push_str(&n.to_string());
        }
        Value::String(s) => write_ascii_json_string(s, out),
        Value::Array(arr) => {
            out.push('[');
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_value(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let sorted: BTreeMap<&String, &Value> = map.iter().collect();
            out.push('{');
            for (idx, (k, v)) in sorted.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_ascii_json_string(k, out);
                out.push(':');
                write_canonical_value(v, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_ascii_json_string(s: &str, out: &mut String) {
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
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c if c.is_ascii() => out.push(c),
            c => {
                let mut buf = [0u16; 2];
                for code_unit in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{:04x}", code_unit));
                }
            }
        }
    }
    out.push('"');
}

pub fn compute_receipt_sha256_from_value(val: &Value) -> Result<String> {
    let obj = val
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("receipt must be a JSON object"))?;
    let mut body = Map::new();
    for (k, v) in obj {
        if k != "receipt_sha256" {
            body.insert(k.clone(), v.clone());
        }
    }
    let canonical = canonical_ascii_json(&Value::Object(body))?;
    let digest = Sha256::digest(canonical.as_bytes());
    Ok(hex::encode(digest))
}

pub fn generate_receipt(
    report: &AuditReport,
    git_commit: Option<&str>,
) -> Result<AdversarialVerificationReceipt> {
    let mut rnd = [0u8; 6];
    rand::rng().fill_bytes(&mut rnd);
    let run_id = format!("adv-mcpshield-{}", hex::encode(rnd));

    let now = OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .unwrap_or_else(|_| OffsetDateTime::now_utc());
    let generated_at_utc = now
        .format(&Rfc3339)
        .context("format RFC3339 timestamp")?;

    let clean_commit = git_commit
        .map(str::trim)
        .filter(|s| is_valid_git_commit(s))
        .unwrap_or("unknown")
        .to_string();

    let verdict = if report.checks_failed == 0 && report.checks_executed > 0 {
        "pass".to_string()
    } else {
        "fail".to_string()
    };

    let findings: Vec<ReceiptFinding> = report
        .findings
        .iter()
        .take(200)
        .map(|f| ReceiptFinding {
            rule_id: clamp_str(&f.vector_id, 120),
            severity: f.severity.as_str().to_string(),
            target: clamp_str(&f.target, 240),
            line: None,
            status: f.status.clone(),
            summary: clamp_str(&f.summary, 400),
        })
        .collect();

    let mut metrics = BTreeMap::new();
    metrics.insert("target".to_string(), json!(clamp_str(&report.target, 240)));
    metrics.insert("mode".to_string(), json!(report.mode));
    metrics.insert("risk_score".to_string(), json!(report.risk_score));
    metrics.insert("posture_score".to_string(), json!(report.posture_score));
    metrics.insert("grade".to_string(), json!(report.grade.as_str()));
    metrics.insert("tools_inspected".to_string(), json!(report.tools_inspected));
    metrics.insert(
        "resources_inspected".to_string(),
        json!(report.resources_inspected),
    );
    metrics.insert(
        "ui_payloads_inspected".to_string(),
        json!(report.ui_payloads_inspected),
    );
    metrics.insert("corpus_vectors".to_string(), json!(29));
    metrics.insert("tool_version".to_string(), json!(crate::VERSION));

    let evidence_caveats = vec![
        "Non-destructive security assessment executed by pba-mcp-shield; does not substitute for full authenticated penetration testing.".to_string(),
        "Zero raw bearer tokens, private keys, or PII values are stored in this receipt.".to_string(),
    ];

    let mut receipt = AdversarialVerificationReceipt {
        schema_version: RECEIPT_SCHEMA_VERSION.to_string(),
        receipt_kind: RECEIPT_KIND.to_string(),
        run_id,
        generated_at_utc,
        git_commit: clean_commit,
        layer: RECEIPT_LAYER.to_string(),
        verdict,
        advisory_only: false,
        zero_pii_verified: true,
        checks_executed: report.checks_executed,
        checks_passed: report.checks_passed,
        checks_failed: report.checks_failed,
        findings,
        metrics,
        evidence_caveats,
        receipt_sha256: "0".repeat(64),
    };

    let val = serde_json::to_value(&receipt)?;
    let sha = compute_receipt_sha256_from_value(&val)?;
    receipt.receipt_sha256 = sha;

    // Post-flight zero-leak egress verification
    let serialized = serde_json::to_string(&receipt)?;
    if let Some(leak) = detect_secret_or_host_path_leak(&serialized) {
        bail!("egress_blocked:receipt_contains_sensitive_pattern:{leak}");
    }

    Ok(receipt)
}

pub fn verify_receipt_json(raw: &str) -> Result<AdversarialVerificationReceipt> {
    let val: Value = serde_json::from_str(raw).context("invalid JSON in receipt")?;
    let obj = val
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("receipt JSON root must be an object"))?;

    // Strict closed schema field set matching schemas/AdversarialVerificationReceipt.v1.schema.json
    let allowed_keys: BTreeSet<&str> = [
        "schema_version",
        "receipt_kind",
        "run_id",
        "generated_at_utc",
        "git_commit",
        "layer",
        "verdict",
        "advisory_only",
        "zero_pii_verified",
        "checks_executed",
        "checks_passed",
        "checks_failed",
        "findings",
        "metrics",
        "evidence_caveats",
        "receipt_sha256",
    ]
    .into_iter()
    .collect();

    for key in obj.keys() {
        if !allowed_keys.contains(key.as_str()) {
            bail!("receipt_schema_violation: unexpected field '{key}'");
        }
    }

    let receipt: AdversarialVerificationReceipt =
        serde_json::from_value(val.clone()).context("receipt missing required fields or wrong types")?;

    if receipt.schema_version != RECEIPT_SCHEMA_VERSION {
        bail!("unsupported_receipt_schema_version: {}", receipt.schema_version);
    }
    if receipt.receipt_kind != RECEIPT_KIND {
        bail!("unsupported_receipt_kind: {}", receipt.receipt_kind);
    }
    if !is_valid_run_id(&receipt.run_id) {
        bail!("invalid_run_id: {}", receipt.run_id);
    }
    if !is_valid_generated_at_utc(&receipt.generated_at_utc) {
        bail!("invalid_generated_at_utc: {}", receipt.generated_at_utc);
    }
    if !is_valid_git_commit(&receipt.git_commit) {
        bail!("invalid_git_commit: {}", receipt.git_commit);
    }
    if !matches!(
        receipt.layer.as_str(),
        "invariant_sast"
            | "property_and_go_fuzz"
            | "mcp_redteam_dast"
            | "guard_mutation_audit"
            | "weekly_governance_rollup"
    ) {
        bail!("invalid_receipt_layer: {}", receipt.layer);
    }
    if !matches!(receipt.verdict.as_str(), "pass" | "fail") {
        bail!("invalid_receipt_verdict: {}", receipt.verdict);
    }
    if !receipt.zero_pii_verified {
        bail!("zero_pii_verified must be true");
    }
    if receipt.evidence_caveats.is_empty() || receipt.evidence_caveats.len() > 20 {
        bail!("evidence_caveats count out of schema bounds (1..=20)");
    }
    for caveat in &receipt.evidence_caveats {
        let len = caveat.chars().count();
        if !(5..=400).contains(&len) {
            bail!("evidence_caveat length out of schema bounds (5..=400)");
        }
    }
    if receipt.findings.len() > 200 {
        bail!("findings count exceeds schema maximum of 200");
    }
    for f in &receipt.findings {
        let rule_len = f.rule_id.chars().count();
        if !(2..=120).contains(&rule_len) {
            bail!("finding rule_id length out of bounds");
        }
        if !matches!(
            f.severity.as_str(),
            "critical" | "high" | "medium" | "low" | "info"
        ) {
            bail!("invalid_finding_severity: {}", f.severity);
        }
        let target_len = f.target.chars().count();
        if !(1..=240).contains(&target_len) {
            bail!("finding target length out of bounds");
        }
        if let Some(line) = f.line {
            if !(1..=1_000_000).contains(&line) {
                bail!("finding line out of bounds");
            }
        }
        if !matches!(
            f.status.as_str(),
            "blocked" | "passed" | "failed" | "killed" | "survived"
        ) {
            bail!("invalid_finding_status: {}", f.status);
        }
        let sum_len = f.summary.chars().count();
        if !(1..=400).contains(&sum_len) {
            bail!("finding summary length out of bounds");
        }
    }
    if receipt.metrics.len() > 64 {
        bail!("metrics count exceeds schema maximum of 64");
    }
    for (k, v) in &receipt.metrics {
        if k.is_empty() || k.len() > 120 {
            bail!("invalid_metric_key");
        }
        match v {
            Value::Null | Value::Bool(_) => {}
            Value::Number(n) => {
                if let Some(f) = n.as_f64() {
                    if !f.is_finite() {
                        bail!("non_finite_metric_value");
                    }
                }
            }
            Value::String(s) => {
                if s.chars().count() > 240 {
                    bail!("metric_string_exceeds_240_chars");
                }
            }
            Value::Array(_) | Value::Object(_) => {
                bail!("nested_metric_value_forbidden");
            }
        }
    }
    if !is_sha256_hex(&receipt.receipt_sha256) {
        bail!("invalid receipt_sha256 format");
    }

    let expected_sha = compute_receipt_sha256_from_value(&val)?;
    if !constant_time_eq(receipt.receipt_sha256.as_bytes(), expected_sha.as_bytes()) {
        bail!("receipt_sha256 mismatch: receipt failed tamper-evident verification");
    }

    if receipt.checks_passed.saturating_add(receipt.checks_failed) != receipt.checks_executed {
        bail!(
            "receipt_check_counts_inconsistent: {} + {} != {}",
            receipt.checks_passed,
            receipt.checks_failed,
            receipt.checks_executed
        );
    }

    let failing_findings = receipt
        .findings
        .iter()
        .filter(|f| f.status == "failed" || f.status == "survived")
        .count();

    if receipt.verdict == "pass" {
        if receipt.checks_executed == 0 {
            bail!("receipt_verdict_inconsistent: verdict='pass' requires checks_executed > 0");
        }
        if receipt.checks_failed != 0 {
            bail!("receipt_verdict_inconsistent: verdict='pass' requires checks_failed == 0");
        }
        if failing_findings > 0 {
            bail!("receipt_verdict_inconsistent: verdict='pass' contains failed/survived findings");
        }
    }

    if let Some(leak) = detect_secret_or_host_path_leak(raw) {
        bail!("egress_blocked:receipt_contains_sensitive_pattern:{leak}");
    }

    Ok(receipt)
}

/// Generates a standards-compliant SARIF 2.1.0 report mapped to the canonical 29-vector corpus.
pub fn to_sarif_json(report: &AuditReport, corpus: &RedTeamCorpus) -> Value {
    let mut rule_ids: BTreeSet<&str> = BTreeSet::new();
    for f in &report.findings {
        rule_ids.insert(f.vector_id.as_str());
    }

    let rules: Vec<Value> = rule_ids
        .into_iter()
        .map(|vid| {
            if let Some(vec) = corpus.find_vector(vid) {
                json!({
                    "id": vec.id,
                    "name": vec.attack_kind,
                    "shortDescription": { "text": vec.title },
                    "fullDescription": { "text": vec.description },
                    "defaultConfiguration": {
                        "level": match vec.severity.as_str() {
                            "critical" | "high" => "error",
                            "medium" => "warning",
                            _ => "note",
                        }
                    },
                    "properties": {
                        "tags": ["security", "mcp", vec.category],
                        "security-severity": match vec.severity.as_str() {
                            "critical" => "9.5",
                            "high" => "7.8",
                            "medium" => "5.3",
                            "low" => "3.1",
                            _ => "1.0",
                        }
                    }
                })
            } else {
                json!({
                    "id": vid,
                    "shortDescription": { "text": vid }
                })
            }
        })
        .collect();

    let results: Vec<Value> = report
        .findings
        .iter()
        .map(|f| {
            json!({
                "ruleId": f.vector_id,
                "level": f.severity.sarif_level(),
                "message": {
                    "text": format!("{} | Remediation: {}", f.summary, f.remediation)
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": f.target
                            }
                        }
                    }
                ],
                "properties": {
                    "category": f.category,
                    "severity": f.severity.as_str(),
                    "security-severity": f.severity.sarif_security_score()
                }
            })
        })
        .collect();

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": crate::SERVICE_NAME,
                        "version": crate::VERSION,
                        "informationUri": "https://purposebuiltautomation.com/mcp-shield",
                        "rules": rules
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": true,
                        "properties": {
                            "target": report.target,
                            "mode": report.mode,
                            "risk_score": report.risk_score,
                            "posture_score": report.posture_score,
                            "grade": report.grade.as_str()
                        }
                    }
                ],
                "results": results
            }
        ]
    })
}

/// XSS-safe, strict-CSP Executive HTML report renderer (zero raw HTML interpolation, zero em-dashes).
pub fn render_html_report(
    report: &AuditReport,
    receipt: &AdversarialVerificationReceipt,
) -> String {
    let mut nonce_bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut nonce_bytes);
    let nonce = hex::encode(nonce_bytes);

    let mut rows = String::new();
    if report.findings.is_empty() {
        rows.push_str("<tr><td colspan=\"5\" class=\"empty-cell\">No security findings detected across inspected controls.</td></tr>");
    } else {
        for f in &report.findings {
            let sev_class = match f.severity.as_str() {
                "critical" => "sev-critical",
                "high" => "sev-high",
                "medium" => "sev-medium",
                "low" => "sev-low",
                _ => "sev-info",
            };
            rows.push_str(&format!(
                "<tr><td class=\"col-nowrap\" data-label=\"Vector\"><code class=\"id-code\">{}</code></td><td class=\"col-nowrap\" data-label=\"Severity\"><span class=\"badge {}\">{}</span></td><td data-label=\"Target\"><code>{}</code></td><td data-label=\"Summary\">{}</td><td data-label=\"Remediation\">{}</td></tr>",
                escape_html(&f.vector_id),
                sev_class,
                escape_html(&f.severity.as_str().to_uppercase()),
                escape_html(&f.target),
                escape_html(&f.summary),
                escape_html(&f.remediation),
            ));
        }
    }

    let mut rem_items = String::new();
    if report.remediation_steps.is_empty() {
        rem_items.push_str("<li>All audited MCP controls passed. Continue automated regression verification in CI.</li>");
    } else {
        for step in &report.remediation_steps {
            rem_items.push_str(&format!("<li>{}</li>", escape_html(step)));
        }
    }

    let grade_class = match report.grade.as_str() {
        "pass" => "grade-pass",
        "warn" => "grade-warn",
        _ => "grade-fail",
    };

    format!(
        r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'nonce-{nonce}'; script-src 'none'; img-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none';">
<title>PBA MCP-Shield Security Report - {target}</title>
<style nonce="{nonce}">
:root {{ --bg:#0b0e14; --panel:#131823; --panel-alt:#182030; --border:#252d3d; --gold:#d4af37; --text:#e8edf5; --muted:#97a3b6; --pass:#22c55e; --warn:#f59e0b; --fail:#ef4444; }}
*, *::before, *::after {{ box-sizing:border-box; }}
html, body {{ max-width:100%; overflow-x:clip; }}
body {{ margin:0; padding:32px; background:var(--bg); color:var(--text); font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; line-height:1.5; overflow-wrap:break-word; }}
.wrap {{ max-width:1120px; width:100%; margin:0 auto; min-width:0; }}
header {{ border-bottom:1px solid var(--border); padding-bottom:18px; margin-bottom:24px; display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; }}
header > div {{ min-width:0; max-width:100%; }}
h1 {{ margin:0; font-size:1.5rem; color:var(--gold); overflow-wrap:anywhere; }}
.meta {{ color:var(--muted); font-size:0.9rem; overflow-wrap:anywhere; }}
.grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:14px; margin-bottom:24px; }}
.card {{ background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:16px; min-width:0; max-width:100%; overflow-wrap:anywhere; }}
.label {{ font-size:0.78rem; text-transform:uppercase; letter-spacing:0.06em; color:var(--muted); }}
.val {{ font-size:1.6rem; font-weight:700; margin-top:4px; }}
.grade-pass {{ color:var(--pass); }}
.grade-warn {{ color:var(--warn); }}
.grade-fail {{ color:var(--fail); }}
.table-wrap {{ width:100%; max-width:100%; overflow-x:auto; -webkit-overflow-scrolling:touch; margin-bottom:24px; }}
table.responsive-table {{ width:100%; border-collapse:collapse; background:var(--panel); border:1px solid var(--border); border-radius:10px; overflow:hidden; }}
.responsive-table th, .responsive-table td {{ text-align:left; padding:12px; border-bottom:1px solid var(--border); vertical-align:top; font-size:0.9rem; overflow-wrap:anywhere; word-break:break-word; }}
.responsive-table th {{ color:var(--gold); background:#171e2c; white-space:nowrap; }}
.col-nowrap {{ white-space:nowrap; }}
.badge {{ display:inline-block; padding:2px 8px; border-radius:6px; font-size:0.75rem; font-weight:700; white-space:nowrap; }}
.sev-critical {{ background:#450a0a; color:#fca5a5; }}
.sev-high {{ background:#431407; color:#fdba74; }}
.sev-medium {{ background:#422006; color:#fcd34d; }}
.sev-low {{ background:#172554; color:#93c5fd; }}
.sev-info {{ background:#1e293b; color:#cbd5e1; }}
code {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:0.85em; color:#f8fafc; overflow-wrap:anywhere; word-break:break-word; background:rgba(255,255,255,0.05); padding:1px 5px; border-radius:4px; }}
.id-code {{ white-space:nowrap; font-weight:700; }}
.receipt {{ background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:16px; font-size:0.85rem; color:var(--muted); overflow-wrap:anywhere; }}
@media (max-width: 760px) {{
  body {{ padding:16px 12px; }}
  h1 {{ font-size:1.25rem; }}
  .grid {{ grid-template-columns:repeat(2,minmax(0,1fr)); gap:10px; }}
  .table-wrap {{ overflow-x:visible; }}
  table.responsive-table {{ background:transparent; border:none; border-radius:0; overflow:visible; }}
  .responsive-table thead {{ display:none; }}
  .responsive-table, .responsive-table tbody, .responsive-table tr, .responsive-table td {{ display:block; width:100%; max-width:100%; }}
  .responsive-table tr {{ background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:12px 14px; margin-bottom:12px; }}
  .responsive-table td {{ padding:7px 0; border-bottom:1px solid rgba(37,45,61,0.6); white-space:normal; }}
  .responsive-table td:first-child {{ padding-top:0; }}
  .responsive-table td:last-child {{ border-bottom:none; padding-bottom:0; }}
  .responsive-table td::before {{ content:attr(data-label); display:block; font-size:0.7rem; font-weight:700; text-transform:uppercase; letter-spacing:0.06em; color:var(--gold); margin-bottom:3px; }}
  .responsive-table td.empty-cell::before {{ content:none; }}
}}
</style>
</head>
<body>
<div class="wrap">
<header>
  <div>
    <h1>Purpose Built Automation: MCP-Shield Executive Security Report</h1>
    <div class="meta">Target: <code>{target}</code> | Mode: <code>{mode}</code> | Generated: {generated}</div>
  </div>
  <div class="val {grade_class}">{grade}</div>
</header>
<section class="grid">
  <div class="card"><div class="label">Risk Score</div><div class="val">{risk}/100</div></div>
  <div class="card"><div class="label">Security Posture</div><div class="val">{posture}/100</div></div>
  <div class="card"><div class="label">Checks Executed</div><div class="val">{executed}</div></div>
  <div class="card"><div class="label">Findings</div><div class="val">{failed}</div></div>
  <div class="card"><div class="label">Tools Inspected</div><div class="val">{tools}</div></div>
</section>
<h2>Findings</h2>
<div class="table-wrap">
<table class="responsive-table">
  <thead><tr><th>Vector</th><th>Severity</th><th>Target</th><th>Summary</th><th>Remediation</th></tr></thead>
  <tbody>{rows}</tbody>
</table>
</div>
<h2>Prioritized Remediation Plan</h2>
<div class="card"><ol>{rem_items}</ol></div>
<h2>Tamper-Evident Receipt</h2>
<div class="receipt">
  <div>Receipt Kind: <code>{kind}</code> | Run ID: <code>{run_id}</code> | Verdict: <code>{verdict}</code></div>
  <div>SHA-256: <code>{sha256}</code></div>
</div>
</div>
</body>
</html>
"#,
        nonce = nonce,
        target = escape_html(&report.target),
        mode = escape_html(&report.mode),
        generated = escape_html(&receipt.generated_at_utc),
        grade_class = grade_class,
        grade = escape_html(&report.grade.as_str().to_uppercase()),
        risk = report.risk_score,
        posture = report.posture_score,
        executed = report.checks_executed,
        failed = report.checks_failed,
        tools = report.tools_inspected,
        rows = rows,
        rem_items = rem_items,
        kind = escape_html(&receipt.receipt_kind),
        run_id = escape_html(&receipt.run_id),
        verdict = escape_html(&receipt.verdict),
        sha256 = escape_html(&receipt.receipt_sha256),
    )
}

pub fn render_markdown_report(
    report: &AuditReport,
    receipt: &AdversarialVerificationReceipt,
) -> String {
    let mut out = String::new();
    out.push_str("# Purpose Built Automation: MCP-Shield Security Report\n\n");
    out.push_str(&format!("- **Target:** `{}`\n", report.target));
    out.push_str(&format!("- **Mode:** `{}`\n", report.mode));
    out.push_str(&format!(
        "- **Grade:** `{}` (Risk Score: `{}/100`, Posture: `{}/100`)\n",
        report.grade.as_str().to_uppercase(),
        report.risk_score,
        report.posture_score
    ));
    out.push_str(&format!(
        "- **Checks:** `{}` executed, `{}` passed, `{}` failed\n",
        report.checks_executed, report.checks_passed, report.checks_failed
    ));
    out.push_str(&format!(
        "- **Receipt:** `{}` (`{}`)\n",
        receipt.run_id, receipt.receipt_sha256
    ));
    out.push_str(&format!(
        "- **Generated (UTC):** `{}`\n\n",
        receipt.generated_at_utc
    ));

    out.push_str("## Findings\n\n");
    if report.findings.is_empty() {
        out.push_str("No security findings detected across inspected controls.\n\n");
    } else {
        out.push_str("| Vector | Severity | Target | Summary |\n");
        out.push_str("| --- | --- | --- | --- |\n");
        for f in &report.findings {
            out.push_str(&format!(
                "| `{}` | `{}` | `{}` | {} |\n",
                f.vector_id,
                f.severity.as_str().to_uppercase(),
                f.target.replace('|', "\\|"),
                f.summary.replace('|', "\\|")
            ));
        }
        out.push('\n');
    }

    out.push_str("## Remediation Checklist\n\n");
    if report.remediation_steps.is_empty() {
        out.push_str("1. All audited MCP controls passed. Keep automated regression gates active.\n");
    } else {
        for (i, step) in report.remediation_steps.iter().enumerate() {
            out.push_str(&format!("{}. {}\n", i + 1, step));
        }
    }
    out
}

pub fn escape_html(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#x27;"),
            other => escaped.push(other),
        }
    }
    escaped
}

fn clamp_str(s: &str, max_chars: usize) -> String {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return "n/a".to_string();
    }
    if trimmed.chars().count() <= max_chars {
        trimmed.to_string()
    } else {
        trimmed.chars().take(max_chars).collect()
    }
}

fn is_valid_run_id(s: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^adv-[a-z0-9_-]{6,64}$").expect("regex"))
        .is_match(s)
}

fn is_valid_generated_at_utc(s: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let matches_pattern = RE
        .get_or_init(|| {
            Regex::new(r"^20\d{2}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$").expect("regex")
        })
        .is_match(s);
    matches_pattern && OffsetDateTime::parse(s, &Rfc3339).is_ok()
}

fn is_valid_git_commit(s: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^([0-9a-f]{7,40}|unknown)$").expect("regex"))
        .is_match(s)
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit_manifest::{
        audit_manifest_input, parse_manifest_value, sample_hardened_pba_manifest,
        sample_vulnerable_manifest,
    };
    use crate::corpus::load_embedded_corpus;

    #[test]
    fn receipt_sha256_verifies_and_detects_tampering() {
        let input = parse_manifest_value(&sample_hardened_pba_manifest()).unwrap();
        let report = audit_manifest_input(&input);
        let receipt = generate_receipt(&report, Some("abcdef1234567")).unwrap();
        assert_eq!(receipt.verdict, "pass");

        let raw = serde_json::to_string_pretty(&receipt).unwrap();
        let verified = verify_receipt_json(&raw).expect("fresh receipt must verify");
        assert_eq!(verified.receipt_sha256, receipt.receipt_sha256);

        // Tamper checks_passed -> SHA-256 mismatch must fail closed
        let mut tampered: Value = serde_json::from_str(&raw).unwrap();
        tampered["checks_passed"] = json!(999);
        let tampered_raw = serde_json::to_string(&tampered).unwrap();
        assert!(verify_receipt_json(&tampered_raw).is_err());

        // Self-signed bypass (verdict=pass with checks_failed=1) must fail closed
        let mut bypass: Value = serde_json::from_str(&raw).unwrap();
        bypass["checks_failed"] = json!(1);
        bypass["checks_executed"] = json!(receipt.checks_executed + 1);
        bypass["receipt_sha256"] = json!(compute_receipt_sha256_from_value(&bypass).unwrap());
        assert!(verify_receipt_json(&serde_json::to_string(&bypass).unwrap()).is_err());

        // W4: Invalid generated_at_utc rejected even with recomputed SHA-256
        let mut bad_ts: Value = serde_json::from_str(&raw).unwrap();
        bad_ts["generated_at_utc"] = json!("not-a-timestamp");
        bad_ts["receipt_sha256"] = json!(compute_receipt_sha256_from_value(&bad_ts).unwrap());
        assert!(verify_receipt_json(&serde_json::to_string(&bad_ts).unwrap()).is_err());

        // W4: Unknown field inside finding rejected (deny_unknown_fields)
        let mut bad_finding: Value = serde_json::from_str(&raw).unwrap();
        bad_finding["findings"] = json!([{
            "rule_id": "SAE-001",
            "severity": "critical",
            "target": "http:test",
            "status": "blocked",
            "summary": "blocked cleanly",
            "extra_field": true
        }]);
        bad_finding["receipt_sha256"] =
            json!(compute_receipt_sha256_from_value(&bad_finding).unwrap());
        assert!(verify_receipt_json(&serde_json::to_string(&bad_finding).unwrap()).is_err());

        // W4: Nested object inside metrics rejected
        let mut bad_metrics: Value = serde_json::from_str(&raw).unwrap();
        bad_metrics["metrics"]["nested"] = json!({"a": 1});
        bad_metrics["receipt_sha256"] =
            json!(compute_receipt_sha256_from_value(&bad_metrics).unwrap());
        assert!(verify_receipt_json(&serde_json::to_string(&bad_metrics).unwrap()).is_err());
    }

    #[test]
    fn sarif_2_1_0_structure_and_xss_safe_html_report() {
        let corpus = load_embedded_corpus().unwrap();
        let mut vuln = sample_vulnerable_manifest();
        vuln["server_name"] = json!("</script><img src=x onerror=alert(1)>");
        let input = parse_manifest_value(&vuln).unwrap();
        let report = audit_manifest_input(&input);

        let sarif = to_sarif_json(&report, &corpus);
        assert_eq!(sarif["version"], "2.1.0");
        assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], "pba-mcp-shield");
        assert!(!sarif["runs"][0]["results"].as_array().unwrap().is_empty());
        assert!(!sarif["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .unwrap()
            .is_empty());

        let receipt = generate_receipt(&report, None).unwrap();
        let html = render_html_report(&report, &receipt);
        assert!(html.contains("default-src 'none'"));
        assert!(!html.contains("<img src=x onerror=alert(1)>"));
        assert!(html.contains("&lt;/script&gt;&lt;img src=x onerror=alert(1)&gt;"));
        assert!(!html.contains('\u{2014}'));

        let md = render_markdown_report(&report, &receipt);
        assert!(md.contains(&receipt.receipt_sha256));
        assert!(!md.contains('\u{2014}'));
    }
}

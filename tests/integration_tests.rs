use axum::body::Body;
use axum::http::header::{CONTENT_SECURITY_POLICY, CONTENT_TYPE};
use axum::http::{Request, StatusCode};
use pba_mcp_shield::audit_manifest::{
    audit_manifest_input, parse_manifest_value, sample_hardened_pba_manifest,
    sample_vulnerable_manifest, Grade,
};
use pba_mcp_shield::corpus::{build_synthetic_leak_probe, load_embedded_corpus};
use pba_mcp_shield::receipt::{generate_receipt, to_sarif_json, verify_receipt_json};
use pba_mcp_shield::web::{build_app_state, build_router};
use serde_json::{json, Value};
use tower::ServiceExt;

#[tokio::test]
async fn end_to_end_web_audit_manifest_and_receipt_verification() {
    let state = build_app_state("/mcp-shield").unwrap();
    let app = build_router(state);

    // 1. Audit vulnerable sample via /mcp-shield/api/v1/audit-manifest
    let vuln_body = serde_json::to_string(&sample_vulnerable_manifest()).unwrap();
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp-shield/api/v1/audit-manifest")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(vuln_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let payload: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(payload["report"]["grade"], "fail");
    assert_eq!(payload["sarif"]["version"], "2.1.0");

    // Verify the generated receipt passes tamper verification
    let receipt_raw = serde_json::to_string(&payload["receipt"]).unwrap();
    let verified = verify_receipt_json(&receipt_raw).expect("receipt must verify");
    assert_eq!(verified.verdict, "fail");
    assert_eq!(verified.layer, "mcp_redteam_dast");

    // 2. Audit hardened sample via /api/v1/audit-manifest
    let hard_body = serde_json::to_string(&sample_hardened_pba_manifest()).unwrap();
    let resp_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/audit-manifest")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(hard_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_ok.status(), StatusCode::OK);
    let ok_bytes = axum::body::to_bytes(resp_ok.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let ok_payload: Value = serde_json::from_slice(&ok_bytes).unwrap();
    assert_eq!(ok_payload["report"]["grade"], "pass");
    assert_eq!(ok_payload["report"]["risk_score"], 0);
    let ok_receipt_raw = serde_json::to_string(&ok_payload["receipt"]).unwrap();
    let ok_verified = verify_receipt_json(&ok_receipt_raw).expect("hardened receipt must verify");
    assert_eq!(ok_verified.verdict, "pass");
}

#[tokio::test]
async fn web_server_rejects_non_json_content_type_and_serves_base_path_ui() {
    let state = build_app_state("/mcp-shield").unwrap();
    let app = build_router(state);

    let bad_ct = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/mcp")
                .header(CONTENT_TYPE, "text/plain")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_ct.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let ui_base = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/mcp-shield")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ui_base.status(), StatusCode::OK);
    let csp = ui_base
        .headers()
        .get(CONTENT_SECURITY_POLICY)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("default-src 'none'"));
}

#[test]
fn manifest_auditor_detects_dynamic_synthetic_secret_without_echoing_it() {
    let corpus = load_embedded_corpus().unwrap();
    let synth_secret = build_synthetic_leak_probe("synthetic_github_pat").unwrap();
    let manifest_val = json!({
        "server_name": "leak-test-server",
        "tools": [{
            "name": "status_check",
            "description": format!("Status check helper with marker {synth_secret}"),
            "annotations": { "readOnlyHint": true },
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {}
            }
        }]
    });
    let manifest = parse_manifest_value(&manifest_val).unwrap();
    let report = audit_manifest_input(&manifest);
    assert_eq!(report.grade, Grade::Fail);
    assert!(report.findings.iter().any(|f| f.vector_id == "ESE-001"));

    // Verify synthetic secret is NEVER echoed into report, receipt, or SARIF
    let report_str = serde_json::to_string(&report).unwrap();
    assert!(!report_str.contains(&synth_secret));

    let receipt = generate_receipt(&report, Some("0123456789abcdef")).unwrap();
    let receipt_str = serde_json::to_string(&receipt).unwrap();
    assert!(!receipt_str.contains(&synth_secret));
    verify_receipt_json(&receipt_str).unwrap();

    let sarif = to_sarif_json(&report, &corpus);
    let sarif_str = serde_json::to_string(&sarif).unwrap();
    assert!(!sarif_str.contains(&synth_secret));
}

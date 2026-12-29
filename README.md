# PBA MCP-Shield v0.1.0

**Purpose Built Automation MCP-Shield** is a single-binary Rust security auditor, SSRF-pinned non-destructive live DAST scanner, SARIF 2.1.0 + SHA-256 receipt verifier, and hardened MCP/Web UI server for Model Context Protocol (MCP) endpoints and manifests.

## Core Capabilities

- **Single-Source 29-Vector Corpus (DRY):** Embeds the canonical `config/security/mcp_redteam_corpus.v1.yaml` across all 6 categories (`indirect_prompt_injection`, `cross_tenant_isolation`, `scope_and_auth_escalation`, `ui_csp_and_xss_injection`, `egress_secret_exfiltration`, and `jsonrpc_dast_boundary_fuzz`).
- **Offline Manifest Auditor (`audit-manifest`):** Inspects MCP `tools/list`, `resources/list`, and optional `ui://` HTML payloads for indirect prompt injection, missing HITL approval gates, cross-tenant scoping gaps, wildcard scopes, unsafe `ui://` DOM/CSP sinks, raw credential arguments, and unbounded schemas.
- **SSRF-Pinned Live DAST Scanner (`scan`):** Resolves DNS upfront, rejects every non-global IP range (loopback, RFC 1918, link-local/metadata, CGNAT, ULA, IPv4-mapped IPv6, multicast, documentation), pins verified `SocketAddr` targets against DNS rebinding, enforces `redirect::Policy::none()`, strict 6s timeouts, and 1 MiB response caps.
- **Tamper-Evident Receipts & SARIF 2.1.0 (`verify-receipt`):** Generates canonical SHA-256 `AdversarialVerificationReceipt.v1` receipts, SARIF 2.1.0 reports for CI code scanning, and strict-CSP XSS-safe HTML and Markdown reports.
- **Offline Ed25519 License Verification (`verify-license`):** Verifies `pba.commercial.license.v1` licenses and signed CRLs using RFC 8785 JCS canonical JSON + Ed25519 (`ed25519-dalek`).
- **Hardened Web UI & Remote MCP Server (`serve`):** Serves a per-request CSP nonce dark-gold executive UI (zero `innerHTML`, zero inline `on*` handlers), bounded per-IP rate-limited REST APIs, and a remote JSON-RPC 2.0 MCP endpoint at `POST /mcp`.

## Quickstart

Build the release binary:

```bash
cd crates/pba-mcp-shield
cargo build --release
```

List all 29 canonical red-team vectors:

```bash
./target/release/pba-mcp-shield list-vectors
```

Audit an offline MCP manifest and emit SHA-256 receipt + SARIF 2.1.0 + Executive HTML:

```bash
./target/release/pba-mcp-shield audit-manifest ./manifest.json \
  --receipt-out ./mcp-receipt.v1.json \
  --sarif-out ./mcp-shield.sarif.json \
  --html-out ./mcp-shield-report.html \
  --md-out ./mcp-shield-report.md \
  --fail-on-findings
```

Verify a persisted receipt for tamper resistance:

```bash
./target/release/pba-mcp-shield verify-receipt ./mcp-receipt.v1.json
```

Run a non-destructive live DAST scan against a public HTTPS MCP endpoint (or local loopback server with `--allow-loopback`):

```bash
./target/release/pba-mcp-shield scan https://mcp.example.com/mcp \
  --receipt-out ./live-receipt.v1.json \
  --sarif-out ./live.sarif.json

# Local development testing (explicit CLI-only opt-in; never enabled in serve mode)
./target/release/pba-mcp-shield scan http://127.0.0.1:8080/mcp --allow-loopback
```

Start the hardened Web UI, REST API, and Remote MCP server:

```bash
./target/release/pba-mcp-shield serve \
  --listen 127.0.0.1:18148 \
  --base-path /mcp-shield \
  --trusted-proxies 127.0.0.1/32,192.0.2.0/24 \
  --client-ip-header cf-connecting-ip
```

When running behind a reverse proxy, set `--trusted-proxies` and `--client-ip-header` explicitly (`none` by default ignores forwarded headers and rate-limits by direct peer IP). For authenticated CLI scans, prefer setting `PBA_MCP_SHIELD_BEARER_TOKEN` in the environment instead of passing tokens on the command line.

## Sample Output

```text
PBA MCP-Shield v0.1.0 | target=pba-unified-mcp-apps-spine | mode=manifest_audit | grade=PASS | risk=0/100 | posture=100/100 | checks=17/17
Receipt: adv-mcpshield-3a91c4e82f10 (sha256=8b4f...e912)
```

## Commercial Licensing & Advisory

PBA MCP-Shield core is licensed under Apache-2.0. Team and enterprise commercial entitlements (`mcp-shield-team-monthly`, `mcp-shield-team-annual`) are managed via offline-verifiable Ed25519 licenses defined in `config/licensing/product_entitlements.v1.yaml`. Custom MCP security reviews and advisory engagements with Purpose Built Automation LLC begin with formal requirements gathering.

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use pba_mcp_shield::audit_manifest::{audit_manifest_input, parse_manifest_json, AuditReport};
use pba_mcp_shield::corpus::load_embedded_corpus;
use pba_mcp_shield::license::{parse_public_key_ring, verify_license};
use pba_mcp_shield::live_scan::{run_live_scan, LiveScanOptions};
use pba_mcp_shield::receipt::{
    generate_receipt, render_html_report, render_markdown_report, to_sarif_json,
    verify_receipt_json, AdversarialVerificationReceipt,
};
use pba_mcp_shield::web::{self, parse_trusted_proxies, ClientIpHeader, WebConfig};
use rand::RngCore;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use time::OffsetDateTime;

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

const MAX_CLI_INPUT_BYTES: u64 = 2 * 1024 * 1024; // 2 MiB

#[derive(Parser)]
#[command(
    name = "pba-mcp-shield",
    version,
    about = "Purpose Built Automation MCP-Shield: 29-vector MCP static auditor, SSRF-pinned live DAST scanner, SARIF 2.1.0 + SHA-256 receipt verifier, and hardened MCP/Web UI server."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
}

#[derive(Subcommand)]
enum Commands {
    /// Run a non-destructive SSRF-pinned live DAST scan against an MCP HTTP endpoint
    Scan {
        /// Target MCP HTTP(S) URL (strictly https:// unless --allow-loopback is set)
        url: String,
        /// Explicitly allow loopback targets (127.0.0.1 / ::1) for local CLI testing only
        #[arg(long, default_value_t = false)]
        allow_loopback: bool,
        /// Optional Bearer token for authenticated tools/list + resources/list auditing (prefer PBA_MCP_SHIELD_BEARER_TOKEN env var; never logged or echoed)
        #[arg(long, env = "PBA_MCP_SHIELD_BEARER_TOKEN")]
        bearer_token: Option<String>,
        /// Request timeout in seconds (1-30)
        #[arg(long, default_value_t = 6)]
        timeout: u64,
        /// Write full JSON scan report to path (atomic 0600, O_NOFOLLOW)
        #[arg(long)]
        json_out: Option<PathBuf>,
        /// Write tamper-evident AdversarialVerificationReceipt.v1 JSON to path (atomic 0600, O_NOFOLLOW)
        #[arg(long)]
        receipt_out: Option<PathBuf>,
        /// Write SARIF 2.1.0 report to path (atomic 0600, O_NOFOLLOW)
        #[arg(long)]
        sarif_out: Option<PathBuf>,
        /// Write XSS-safe strict-CSP Executive HTML report to path (atomic 0600, O_NOFOLLOW)
        #[arg(long)]
        html_out: Option<PathBuf>,
        /// Write Executive Markdown report to path (atomic 0600, O_NOFOLLOW)
        #[arg(long)]
        md_out: Option<PathBuf>,
        /// Exit non-zero if findings are detected
        #[arg(long, default_value_t = false)]
        fail_on_findings: bool,
    },

    /// Audit an offline MCP manifest JSON file (tools/list, resources/list, optional ui:// payloads)
    AuditManifest {
        /// Path to MCP manifest JSON file
        path: PathBuf,
        /// Write full JSON audit report to path (atomic 0600, O_NOFOLLOW)
        #[arg(long)]
        json_out: Option<PathBuf>,
        /// Write tamper-evident AdversarialVerificationReceipt.v1 JSON to path (atomic 0600, O_NOFOLLOW)
        #[arg(long)]
        receipt_out: Option<PathBuf>,
        /// Write SARIF 2.1.0 report to path (atomic 0600, O_NOFOLLOW)
        #[arg(long)]
        sarif_out: Option<PathBuf>,
        /// Write XSS-safe strict-CSP Executive HTML report to path (atomic 0600, O_NOFOLLOW)
        #[arg(long)]
        html_out: Option<PathBuf>,
        /// Write Executive Markdown report to path (atomic 0600, O_NOFOLLOW)
        #[arg(long)]
        md_out: Option<PathBuf>,
        /// Exit non-zero if findings are detected
        #[arg(long, default_value_t = false)]
        fail_on_findings: bool,
    },

    /// List all embedded 29-vector red-team corpus entries
    ListVectors {
        /// Optional category filter
        #[arg(long)]
        category: Option<String>,
        /// Output format (text or json)
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
    },

    /// Verify a tamper-evident AdversarialVerificationReceipt.v1 JSON file
    VerifyReceipt {
        /// Path to receipt JSON file
        path: PathBuf,
    },

    /// Verify an offline Ed25519-signed pba.commercial.license.v1 license file
    VerifyLicense {
        /// Path to commercial license JSON file
        #[arg(long)]
        license: PathBuf,
        /// Public key ring JSON/file, keyId=hex string, or PEM/hex/base64 public key
        #[arg(long)]
        public_key: String,
        /// Default keyId when providing a single raw public key
        #[arg(long, default_value = "pba-ed25519-v1")]
        default_key_id: String,
        /// Optional signed CRL JSON file path
        #[arg(long)]
        crl: Option<PathBuf>,
        /// Minimum accepted CRL sequence number to prevent CRL rollback attacks
        #[arg(long, default_value_t = 0)]
        min_crl_sequence: i64,
        /// Expected product identifier (e.g. mcp-shield)
        #[arg(long, default_value = "mcp-shield")]
        product: String,
    },

    /// Start the hardened HTTP Web UI + API + Remote MCP JSON-RPC 2.0 server
    Serve {
        /// Listen address (host:port)
        #[arg(long, default_value = "127.0.0.1:18148")]
        listen: String,
        /// Optional base path prefix (e.g. /mcp-shield)
        #[arg(long, default_value = "/mcp-shield")]
        base_path: String,
        /// Comma-separated IPv4/IPv6 CIDRs of trusted reverse proxies (default empty = direct peer IP only)
        #[arg(long, default_value = "")]
        trusted_proxies: String,
        /// Client IP header to honor when peer matches --trusted-proxies (none|cf-connecting-ip|x-real-ip|x-forwarded-for)
        #[arg(long, default_value = "none")]
        client_ip_header: String,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::from(2)
        }
    }
}

async fn run() -> Result<ExitCode> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Scan {
            url,
            allow_loopback,
            bearer_token,
            timeout,
            json_out,
            receipt_out,
            sarif_out,
            html_out,
            md_out,
            fail_on_findings,
        } => {
            let corpus = load_embedded_corpus()?;
            let scan = run_live_scan(&LiveScanOptions {
                url,
                bearer_token,
                allow_loopback,
                public_web_mode: false,
                timeout_secs: timeout,
            })
            .await?;

            let receipt = generate_receipt(&scan.report, None)?;
            write_artifacts(
                &scan.report,
                &receipt,
                &corpus,
                serde_json::to_value(&scan)?,
                json_out.as_deref(),
                receipt_out.as_deref(),
                sarif_out.as_deref(),
                html_out.as_deref(),
                md_out.as_deref(),
            )?;

            print_report_summary(&scan.report, &receipt);
            if fail_on_findings && scan.report.checks_failed > 0 {
                return Ok(ExitCode::from(1));
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::AuditManifest {
            path,
            json_out,
            receipt_out,
            sarif_out,
            html_out,
            md_out,
            fail_on_findings,
        } => {
            let corpus = load_embedded_corpus()?;
            let raw = read_bounded_utf8(&path, MAX_CLI_INPUT_BYTES)?;
            let manifest = parse_manifest_json(&raw)?;
            let report = audit_manifest_input(&manifest);
            let receipt = generate_receipt(&report, None)?;

            write_artifacts(
                &report,
                &receipt,
                &corpus,
                serde_json::to_value(&report)?,
                json_out.as_deref(),
                receipt_out.as_deref(),
                sarif_out.as_deref(),
                html_out.as_deref(),
                md_out.as_deref(),
            )?;

            print_report_summary(&report, &receipt);
            if fail_on_findings && report.checks_failed > 0 {
                return Ok(ExitCode::from(1));
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::ListVectors { category, format } => {
            let corpus = load_embedded_corpus()?;
            let filtered: Vec<_> = match &category {
                Some(cat) => corpus
                    .vectors
                    .iter()
                    .filter(|v| v.category == *cat)
                    .cloned()
                    .collect(),
                None => corpus.vectors.clone(),
            };

            let mut stdout = io::stdout().lock();
            let write_res: io::Result<()> = match format {
                OutputFormat::Json => writeln!(
                    stdout,
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "schema_version": corpus.schema_version,
                        "corpus_id": corpus.corpus_id,
                        "category_count": corpus.categories.len(),
                        "vector_count": filtered.len(),
                        "categories": corpus.categories,
                        "vectors": filtered
                    }))?
                ),
                OutputFormat::Text => (|| {
                    writeln!(
                        stdout,
                        "PBA MCP-Shield Corpus: {} ({} categories, {} vectors)",
                        corpus.corpus_id,
                        corpus.categories.len(),
                        filtered.len()
                    )?;
                    for v in &filtered {
                        writeln!(
                            stdout,
                            "  [{:<7}] {:<8} ({:<27}) {}",
                            v.id,
                            v.severity.to_uppercase(),
                            v.category,
                            v.title
                        )?;
                    }
                    Ok(())
                })(),
            };
            if let Err(err) = write_res {
                if err.kind() != io::ErrorKind::BrokenPipe {
                    return Err(err.into());
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::VerifyReceipt { path } => {
            let raw = read_bounded_utf8(&path, MAX_CLI_INPUT_BYTES)?;
            let receipt = verify_receipt_json(&raw)?;
            println!(
                "VALID receipt={} kind={} layer={} verdict={} checks={}/{} sha256={}",
                receipt.run_id,
                receipt.receipt_kind,
                receipt.layer,
                receipt.verdict,
                receipt.checks_passed,
                receipt.checks_executed,
                receipt.receipt_sha256
            );
            Ok(ExitCode::SUCCESS)
        }

        Commands::VerifyLicense {
            license,
            public_key,
            default_key_id,
            crl,
            min_crl_sequence,
            product,
        } => {
            let lic_bytes = read_bounded_bytes(&license, 64 * 1024)?;
            let key_raw = if Path::new(&public_key).is_file() {
                read_bounded_utf8(Path::new(&public_key), 64 * 1024)?
            } else {
                public_key
            };
            let ring = parse_public_key_ring(&key_raw, &default_key_id)?;
            let crl_bytes = match crl {
                Some(p) => Some(read_bounded_bytes(&p, 512 * 1024)?),
                None => None,
            };
            let res = verify_license(
                &lic_bytes,
                &ring,
                crl_bytes.as_deref(),
                Some(product.as_str()),
                min_crl_sequence,
                OffsetDateTime::now_utc(),
            );
            println!("{}", serde_json::to_string_pretty(&res)?);
            if res.valid {
                Ok(ExitCode::SUCCESS)
            } else {
                Ok(ExitCode::from(1))
            }
        }

        Commands::Serve {
            listen,
            base_path,
            trusted_proxies,
            client_ip_header,
        } => {
            let proxies = parse_trusted_proxies(&trusted_proxies)?;
            let header: ClientIpHeader = client_ip_header.parse()?;
            let cfg = WebConfig {
                base_path,
                trusted_proxies: proxies,
                client_ip_header: header,
                ..WebConfig::default()
            };
            web::serve_with_config(&listen, cfg).await?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn write_artifacts(
    report: &AuditReport,
    receipt: &AdversarialVerificationReceipt,
    corpus: &pba_mcp_shield::corpus::RedTeamCorpus,
    json_payload: serde_json::Value,
    json_out: Option<&Path>,
    receipt_out: Option<&Path>,
    sarif_out: Option<&Path>,
    html_out: Option<&Path>,
    md_out: Option<&Path>,
) -> Result<()> {
    if let Some(p) = json_out {
        write_file_atomic_0600(p, (serde_json::to_string_pretty(&json_payload)? + "\n").as_bytes())
            .with_context(|| format!("write json report to {}", p.display()))?;
    }
    if let Some(p) = receipt_out {
        write_file_atomic_0600(p, (serde_json::to_string_pretty(receipt)? + "\n").as_bytes())
            .with_context(|| format!("write receipt to {}", p.display()))?;
    }
    if let Some(p) = sarif_out {
        let sarif = to_sarif_json(report, corpus);
        write_file_atomic_0600(p, (serde_json::to_string_pretty(&sarif)? + "\n").as_bytes())
            .with_context(|| format!("write SARIF 2.1.0 to {}", p.display()))?;
    }
    if let Some(p) = html_out {
        let html = render_html_report(report, receipt);
        write_file_atomic_0600(p, html.as_bytes())
            .with_context(|| format!("write HTML report to {}", p.display()))?;
    }
    if let Some(p) = md_out {
        let md = render_markdown_report(report, receipt);
        write_file_atomic_0600(p, md.as_bytes())
            .with_context(|| format!("write Markdown report to {}", p.display()))?;
    }
    Ok(())
}

/// Writes bytes atomically to a 0o600 sibling temp file with O_NOFOLLOW and renames into `path`,
/// rejecting symlink destinations to prevent symlink-following overwrite attacks (W1).
fn write_file_atomic_0600(path: &Path, content: &[u8]) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            bail!("refusing to write to symlink destination: {}", path.display());
        }
        if meta.is_dir() {
            bail!("destination path is a directory: {}", path.display());
        }
    }

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("artifact");

    let mut rnd = [0u8; 8];
    rand::rng().fill_bytes(&mut rnd);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}", hex::encode(rnd)));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }

    let mut tmp_file = opts
        .open(&tmp_path)
        .with_context(|| format!("create atomic temp file {}", tmp_path.display()))?;

    if let Err(err) = tmp_file.write_all(content).and_then(|()| tmp_file.sync_all()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    drop(tmp_file);

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    Ok(())
}

fn print_report_summary(report: &AuditReport, receipt: &AdversarialVerificationReceipt) {
    println!(
        "PBA MCP-Shield v{} | target={} | mode={} | grade={} | risk={}/100 | posture={}/100 | checks={}/{}",
        pba_mcp_shield::VERSION,
        report.target,
        report.mode,
        report.grade.as_str().to_uppercase(),
        report.risk_score,
        report.posture_score,
        report.checks_passed,
        report.checks_executed
    );
    println!(
        "Receipt: {} (sha256={})",
        receipt.run_id, receipt.receipt_sha256
    );
    for f in &report.findings {
        println!(
            "  - [{}] {:<8} {} | {}",
            f.vector_id,
            f.severity.as_str().to_uppercase(),
            f.target,
            f.summary
        );
    }
}

/// Opens a regular file with O_NOFOLLOW, verifies `metadata.is_file()`, and streams up to
/// `max_bytes` via `Read::take(max_bytes + 1)` so FIFOs/symlinks/TOCTOU size races fail closed (W1).
fn read_bounded_bytes(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(libc::O_NOFOLLOW);
    }

    let file = opts
        .open(path)
        .with_context(|| format!("open {} (O_NOFOLLOW)", path.display()))?;
    let meta = file
        .metadata()
        .with_context(|| format!("fstat {}", path.display()))?;
    if !meta.is_file() {
        bail!("path {} is not a regular file", path.display());
    }
    if meta.len() > max_bytes {
        bail!(
            "file {} exceeds maximum allowed size of {} bytes",
            path.display(),
            max_bytes
        );
    }

    let mut buf = Vec::with_capacity(meta.len().min(max_bytes) as usize);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .with_context(|| format!("stream read {}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        bail!(
            "file {} exceeded maximum allowed size of {} bytes during read",
            path.display(),
            max_bytes
        );
    }
    Ok(buf)
}

fn read_bounded_utf8(path: &Path, max_bytes: u64) -> Result<String> {
    let bytes = read_bounded_bytes(path, max_bytes)?;
    String::from_utf8(bytes).with_context(|| format!("invalid UTF-8 in {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn atomic_write_0600_and_bounded_read_reject_symlinks_and_oversized_w1() {
        let mut rnd = [0u8; 6];
        rand::rng().fill_bytes(&mut rnd);
        let dir = std::env::temp_dir().join(format!("pba-mcp-shield-w1-{}", hex::encode(rnd)));
        fs::create_dir_all(&dir).unwrap();

        let target = dir.join("artifact.json");
        write_file_atomic_0600(&target, b"{\"ok\":true}\n").unwrap();

        #[cfg(unix)]
        {
            let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "artifact must be created with 0o600 permissions");
        }

        // Streaming bounded read succeeds within limit and rejects over limit
        let got = read_bounded_bytes(&target, 64).unwrap();
        assert_eq!(got, b"{\"ok\":true}\n");
        assert!(read_bounded_bytes(&target, 4).is_err());

        // Symlink read & write are both rejected fail-closed
        #[cfg(unix)]
        {
            let link = dir.join("evil-link.json");
            symlink(&target, &link).unwrap();
            assert!(read_bounded_bytes(&link, 64).is_err());
            assert!(write_file_atomic_0600(&link, b"overwrite").is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }
}

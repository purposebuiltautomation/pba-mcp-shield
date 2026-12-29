pub mod audit_manifest;
pub mod corpus;
pub mod license;
pub mod live_scan;
pub mod receipt;
pub mod ssrf;
pub mod web;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const SERVICE_NAME: &str = "pba-mcp-shield";

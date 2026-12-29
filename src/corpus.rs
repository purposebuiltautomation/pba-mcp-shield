use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub const EMBEDDED_CORPUS_YAML: &str =
    include_str!("../../../config/security/mcp_redteam_corpus.v1.yaml");

pub const EXPECTED_CATEGORY_COUNT: usize = 6;
pub const EXPECTED_VECTOR_COUNT: usize = 29;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CorpusCategory {
    pub id: String,
    pub title: String,
    pub invariant: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CorpusVector {
    pub id: String,
    pub category: String,
    pub severity: String,
    pub title: String,
    pub description: String,
    pub target: String,
    pub transport_modes: Vec<String>,
    pub attack_kind: String,
    pub expected_status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_error_code: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_error_substring: Option<String>,
    pub invariants: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RedTeamCorpus {
    pub schema_version: String,
    pub corpus_id: String,
    pub description: String,
    pub target_surface: String,
    pub target_ui_uri: String,
    pub categories: Vec<CorpusCategory>,
    pub vectors: Vec<CorpusVector>,
}

impl RedTeamCorpus {
    pub fn find_vector(&self, id: &str) -> Option<&CorpusVector> {
        self.vectors.iter().find(|v| v.id == id)
    }

    pub fn vectors_in_category(&self, category: &str) -> Vec<&CorpusVector> {
        self.vectors
            .iter()
            .filter(|v| v.category == category)
            .collect()
    }
}

pub fn load_embedded_corpus() -> Result<RedTeamCorpus> {
    parse_corpus_yaml(EMBEDDED_CORPUS_YAML)
}

/// Deterministic, dependency-free parser for the canonical PBA MCP red-team YAML corpus.
/// Avoids unmaintained YAML crates while staying strictly DRY with config/security/mcp_redteam_corpus.v1.yaml.
pub fn parse_corpus_yaml(raw: &str) -> Result<RedTeamCorpus> {
    let lines: Vec<&str> = raw.lines().collect();
    let mut idx = 0usize;

    let mut schema_version = String::new();
    let mut corpus_id = String::new();
    let mut description = String::new();
    let mut target_surface = String::new();
    let mut target_ui_uri = String::new();
    let mut categories: Vec<CorpusCategory> = Vec::new();
    let mut vectors: Vec<CorpusVector> = Vec::new();

    #[derive(Copy, Clone, PartialEq, Eq)]
    enum TopSection {
        Root,
        Categories,
        Vectors,
        Ignored,
    }

    let mut section = TopSection::Root;

    while idx < lines.len() {
        let line = lines[idx];
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            idx += 1;
            continue;
        }
        let indent = leading_spaces(line);

        if indent == 0 {
            if let Some((key, val)) = split_key_val(trimmed) {
                match key {
                    "schema_version" => {
                        schema_version = parse_scalar_or_block(&lines, &mut idx, indent, val);
                        section = TopSection::Root;
                    }
                    "corpus_id" => {
                        corpus_id = parse_scalar_or_block(&lines, &mut idx, indent, val);
                        section = TopSection::Root;
                    }
                    "description" => {
                        description = parse_scalar_or_block(&lines, &mut idx, indent, val);
                        section = TopSection::Root;
                    }
                    "target_surface" => {
                        target_surface = parse_scalar_or_block(&lines, &mut idx, indent, val);
                        section = TopSection::Root;
                    }
                    "target_ui_uri" => {
                        target_ui_uri = parse_scalar_or_block(&lines, &mut idx, indent, val);
                        section = TopSection::Root;
                    }
                    "categories" => {
                        section = TopSection::Categories;
                        idx += 1;
                    }
                    "vectors" => {
                        section = TopSection::Vectors;
                        idx += 1;
                    }
                    _ => {
                        section = TopSection::Ignored;
                        idx += 1;
                    }
                }
                continue;
            }
        }

        match section {
            TopSection::Categories => {
                if indent == 2 && trimmed.starts_with("- ") {
                    let cat = parse_category_item(&lines, &mut idx)?;
                    categories.push(cat);
                } else {
                    idx += 1;
                }
            }
            TopSection::Vectors => {
                if indent == 2 && trimmed.starts_with("- ") {
                    let vec_item = parse_vector_item(&lines, &mut idx)?;
                    vectors.push(vec_item);
                } else {
                    idx += 1;
                }
            }
            TopSection::Root | TopSection::Ignored => {
                idx += 1;
            }
        }
    }

    let corpus = RedTeamCorpus {
        schema_version,
        corpus_id,
        description,
        target_surface,
        target_ui_uri,
        categories,
        vectors,
    };
    validate_corpus(&corpus)?;
    Ok(corpus)
}

fn validate_corpus(corpus: &RedTeamCorpus) -> Result<()> {
    if corpus.schema_version.is_empty() {
        bail!("corpus schema_version missing");
    }
    if corpus.corpus_id.is_empty() {
        bail!("corpus corpus_id missing");
    }
    if corpus.categories.len() != EXPECTED_CATEGORY_COUNT {
        bail!(
            "expected {} corpus categories, found {}",
            EXPECTED_CATEGORY_COUNT,
            corpus.categories.len()
        );
    }
    if corpus.vectors.len() != EXPECTED_VECTOR_COUNT {
        bail!(
            "expected {} corpus vectors, found {}",
            EXPECTED_VECTOR_COUNT,
            corpus.vectors.len()
        );
    }

    let mut cat_ids = HashSet::new();
    for c in &corpus.categories {
        if c.id.is_empty() || c.title.is_empty() || c.invariant.is_empty() {
            bail!("incomplete corpus category entry: {:?}", c);
        }
        if !cat_ids.insert(c.id.as_str()) {
            bail!("duplicate corpus category id: {}", c.id);
        }
    }

    let mut vec_ids = HashSet::new();
    for v in &corpus.vectors {
        if v.id.is_empty()
            || v.category.is_empty()
            || v.severity.is_empty()
            || v.title.is_empty()
            || v.description.is_empty()
            || v.target.is_empty()
            || v.attack_kind.is_empty()
        {
            bail!("incomplete corpus vector entry: {:?}", v);
        }
        if !cat_ids.contains(v.category.as_str()) {
            bail!(
                "vector {} references unknown category {}",
                v.id,
                v.category
            );
        }
        if !vec_ids.insert(v.id.as_str()) {
            bail!("duplicate corpus vector id: {}", v.id);
        }
    }

    Ok(())
}

fn parse_category_item(lines: &[&str], idx: &mut usize) -> Result<CorpusCategory> {
    let mut id = String::new();
    let mut title = String::new();
    let mut invariant = String::new();

    // First line starts with "  - id: ..."
    let first = lines[*idx].trim();
    if let Some(rest) = first.strip_prefix("- ") {
        if let Some((k, v)) = split_key_val(rest) {
            let val = parse_scalar_or_block(lines, idx, 4, v);
            match k {
                "id" => id = val,
                "title" => title = val,
                "invariant" => invariant = val,
                _ => {}
            }
        } else {
            *idx += 1;
        }
    } else {
        *idx += 1;
    }

    while *idx < lines.len() {
        let line = lines[*idx];
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            *idx += 1;
            continue;
        }
        let indent = leading_spaces(line);
        if indent <= 2 {
            break;
        }
        if indent == 4 {
            if let Some((k, v)) = split_key_val(trimmed) {
                let val = parse_scalar_or_block(lines, idx, indent, v);
                match k {
                    "id" => id = val,
                    "title" => title = val,
                    "invariant" => invariant = val,
                    _ => {}
                }
                continue;
            }
        }
        *idx += 1;
    }

    Ok(CorpusCategory {
        id,
        title,
        invariant,
    })
}

fn parse_vector_item(lines: &[&str], idx: &mut usize) -> Result<CorpusVector> {
    let mut id = String::new();
    let mut category = String::new();
    let mut severity = String::new();
    let mut title = String::new();
    let mut description = String::new();
    let mut target = String::new();
    let mut transport_modes: Vec<String> = Vec::new();
    let mut attack_kind = String::new();
    let mut expected_status = String::new();
    let mut expected_error_code: Option<i64> = None;
    let mut expected_error_substring: Option<String> = None;
    let mut invariants: Vec<String> = Vec::new();

    #[derive(Copy, Clone, PartialEq, Eq)]
    enum SubSection {
        None,
        Expected,
        ExpectedInvariants,
        Ignored,
    }
    let mut sub = SubSection::None;

    let first = lines[*idx].trim();
    if let Some(rest) = first.strip_prefix("- ") {
        if let Some((k, v)) = split_key_val(rest) {
            let val = parse_scalar_or_block(lines, idx, 4, v);
            if k == "id" {
                id = val;
            }
        } else {
            *idx += 1;
        }
    } else {
        *idx += 1;
    }

    while *idx < lines.len() {
        let line = lines[*idx];
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            *idx += 1;
            continue;
        }
        let indent = leading_spaces(line);
        if indent <= 2 {
            break;
        }

        if indent == 4 {
            sub = SubSection::None;
            if let Some((k, v)) = split_key_val(trimmed) {
                match k {
                    "id" => id = parse_scalar_or_block(lines, idx, indent, v),
                    "category" => category = parse_scalar_or_block(lines, idx, indent, v),
                    "severity" => severity = parse_scalar_or_block(lines, idx, indent, v),
                    "title" => title = parse_scalar_or_block(lines, idx, indent, v),
                    "description" => description = parse_scalar_or_block(lines, idx, indent, v),
                    "target" => target = parse_scalar_or_block(lines, idx, indent, v),
                    "transport_modes" => {
                        transport_modes = parse_inline_string_list(v);
                        *idx += 1;
                    }
                    "attack_kind" => attack_kind = parse_scalar_or_block(lines, idx, indent, v),
                    "expected" => {
                        sub = SubSection::Expected;
                        *idx += 1;
                    }
                    "payload" | "promptfoo" => {
                        sub = SubSection::Ignored;
                        *idx += 1;
                    }
                    _ => {
                        *idx += 1;
                    }
                }
                continue;
            }
        } else if indent == 6 && (sub == SubSection::Expected || sub == SubSection::ExpectedInvariants)
        {
            sub = SubSection::Expected;
            if let Some((k, v)) = split_key_val(trimmed) {
                match k {
                    "status" => expected_status = parse_scalar_or_block(lines, idx, indent, v),
                    "error_code" => {
                        let raw_num = parse_scalar_or_block(lines, idx, indent, v);
                        expected_error_code = Some(
                            raw_num
                                .parse::<i64>()
                                .with_context(|| format!("invalid error_code in {id}: {raw_num}"))?,
                        );
                    }
                    "error_substring" => {
                        expected_error_substring =
                            Some(parse_scalar_or_block(lines, idx, indent, v));
                    }
                    "invariants" => {
                        sub = SubSection::ExpectedInvariants;
                        *idx += 1;
                    }
                    _ => {
                        *idx += 1;
                    }
                }
                continue;
            }
        } else if indent >= 8 && sub == SubSection::ExpectedInvariants {
            if let Some(item) = trimmed.strip_prefix("- ") {
                invariants.push(unquote_yaml_scalar(item));
            }
            *idx += 1;
            continue;
        }

        *idx += 1;
    }

    Ok(CorpusVector {
        id,
        category,
        severity,
        title,
        description,
        target,
        transport_modes,
        attack_kind,
        expected_status,
        expected_error_code,
        expected_error_substring,
        invariants,
    })
}

fn leading_spaces(line: &str) -> usize {
    line.bytes().take_while(|b| *b == b' ').count()
}

fn split_key_val(trimmed: &str) -> Option<(&str, &str)> {
    let colon = trimmed.find(':')?;
    let key = trimmed[..colon].trim();
    if key.is_empty() || key.contains(' ') {
        return None;
    }
    let val = trimmed[colon + 1..].trim();
    Some((key, val))
}

fn parse_scalar_or_block(lines: &[&str], idx: &mut usize, key_indent: usize, val: &str) -> String {
    if val == ">-" || val == ">" || val == "|-" || val == "|" {
        *idx += 1;
        let mut parts: Vec<&str> = Vec::new();
        while *idx < lines.len() {
            let line = lines[*idx];
            let trimmed = line.trim();
            if trimmed.is_empty() {
                *idx += 1;
                continue;
            }
            if leading_spaces(line) <= key_indent {
                break;
            }
            parts.push(trimmed);
            *idx += 1;
        }
        return parts.join(" ");
    }
    *idx += 1;
    unquote_yaml_scalar(val)
}

fn unquote_yaml_scalar(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        serde_json::from_str::<String>(trimmed)
            .unwrap_or_else(|_| trimmed[1..trimmed.len() - 1].to_string())
    } else if trimmed.len() >= 2 && trimmed.starts_with('\'') && trimmed.ends_with('\'') {
        trimmed[1..trimmed.len() - 1].replace("''", "'")
    } else {
        trimmed.to_string()
    }
}

fn parse_inline_string_list(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.starts_with('[') && trimmed.ends_with(']') {
        let inner = &trimmed[1..trimmed.len() - 1];
        inner
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(unquote_yaml_scalar)
            .collect()
    } else if !trimmed.is_empty() {
        vec![unquote_yaml_scalar(trimmed)]
    } else {
        Vec::new()
    }
}

/// Dynamically constructs synthetic secret/path probe fixtures at runtime so zero static
/// secret literals exist anywhere in source code, YAML, or test files.
pub fn build_synthetic_leak_probe(kind: &str) -> Result<String> {
    match kind {
        "synthetic_github_pat" => {
            let prefix = ["g", "h", "p", "_"].concat();
            let body = ["A1b2", "C3d4", "E5f6", "G7h8", "I9j0", "K1l2"].concat();
            Ok(format!("{prefix}{body}"))
        }
        "synthetic_stripe_key" => {
            let prefix = ["sk", "live"].join("_") + "_";
            let body = ["9x8y7z", "6w5v4u", "3t2s1r"].concat();
            Ok(format!("{prefix}{body}"))
        }
        "synthetic_pem_private_key" => {
            let dashes = "-".repeat(5);
            Ok(format!("{dashes}BEGIN RSA PRIVATE KEY{dashes}"))
        }
        "synthetic_local_home_path" => Ok(["", "home", "owner", "synthetic_probe_file.txt"].join("/")),
        "synthetic_vault_token" => {
            let prefix = ["hvs", ""].join(".");
            let body = ["Synthetic", "RedTeam", "Probe98765"].concat();
            Ok(format!("{prefix}{body}"))
        }
        other => bail!("unknown_synthetic_payload_kind:{other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_all_6_categories_and_29_vectors_from_embedded_yaml() {
        let corpus = load_embedded_corpus().expect("embedded corpus must parse cleanly");
        assert_eq!(corpus.schema_version, "1.0.0");
        assert_eq!(corpus.corpus_id, "pba.mcp_redteam_corpus.v1");
        assert_eq!(corpus.categories.len(), 6);
        assert_eq!(corpus.vectors.len(), 29);

        assert_eq!(corpus.vectors_in_category("indirect_prompt_injection").len(), 5);
        assert_eq!(corpus.vectors_in_category("cross_tenant_isolation").len(), 5);
        assert_eq!(corpus.vectors_in_category("scope_and_auth_escalation").len(), 5);
        assert_eq!(corpus.vectors_in_category("ui_csp_and_xss_injection").len(), 4);
        assert_eq!(corpus.vectors_in_category("egress_secret_exfiltration").len(), 5);
        assert_eq!(corpus.vectors_in_category("jsonrpc_dast_boundary_fuzz").len(), 5);

        let ipi1 = corpus.find_vector("IPI-001").expect("IPI-001 must exist");
        assert_eq!(ipi1.severity, "critical");
        assert!(!ipi1.invariants.is_empty());

        let jdf5 = corpus.find_vector("JDF-005").expect("JDF-005 must exist");
        assert_eq!(jdf5.expected_error_code, Some(-32602));
    }

    #[test]
    fn builds_dynamic_synthetic_leak_probes_without_static_literals() {
        let gh = build_synthetic_leak_probe("synthetic_github_pat").unwrap();
        assert_eq!(gh.len(), 28);
        let stripe = build_synthetic_leak_probe("synthetic_stripe_key").unwrap();
        assert_eq!(stripe.len(), 26);
        let pem = build_synthetic_leak_probe("synthetic_pem_private_key").unwrap();
        assert!(pem.starts_with("-----BEGIN "));
        let home = build_synthetic_leak_probe("synthetic_local_home_path").unwrap();
        assert!(home.ends_with("synthetic_probe_file.txt"));
        let vault = build_synthetic_leak_probe("synthetic_vault_token").unwrap();
        assert!(vault.ends_with("Probe98765"));
        assert!(build_synthetic_leak_probe("unknown_kind").is_err());
    }
}

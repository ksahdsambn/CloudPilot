//! Secret redaction and evidence leak detection for acceptance artifacts (`QA-01`).

use anyhow::{bail, Context, Result};
use std::fs;
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretFinding {
    pub file: String,
    pub line: usize,
    pub kind: &'static str,
}

const SENSITIVE_KEYS: &[&str] = &[
    "aws_secret_access_key",
    "secret_access_key",
    "aws_session_token",
    "session_token",
    "csrf_token",
    "x_csrf_token",
    "x-csrf-token",
    "client_secret",
    "private_key",
    "master_key",
    "bot_token",
    "webhook_secret",
    "signing_secret",
    "api_token",
    "api_key",
    "x-api-key",
    "password",
    "passwd",
    "authorization",
];

fn is_token_boundary(b: Option<u8>) -> bool {
    match b {
        None => true,
        Some(ch) => !(ch.is_ascii_alphanumeric() || ch == b'_'),
    }
}

fn is_upper_alnum(b: u8) -> bool {
    b.is_ascii_uppercase() || b.is_ascii_digit()
}

fn is_telegram_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn is_safe_placeholder(val: &str) -> bool {
    let trimmed = val.trim();
    if trimmed.is_empty() || trimmed.len() < 6 {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    trimmed == "[REDACTED]"
        || trimmed == "<REDACTED>"
        || trimmed.starts_with("[REDACTED]")
        || trimmed.chars().all(|c| c == '*')
        || lower == "null"
        || lower == "none"
        || lower == "redacted"
        || lower == "[redacted]"
}

/// Redact known secret patterns from `input` by replacing secret payloads with `[REDACTED]`.
#[must_use]
pub fn redact_secrets(input: &str) -> String {
    let mut out_lines = Vec::new();
    for line in input.lines() {
        out_lines.push(redact_line(line));
    }
    let mut joined = out_lines.join("\n");
    if input.ends_with('\n') {
        joined.push('\n');
    }
    joined
}

fn redact_line(line: &str) -> String {
    let mut cur = line.to_string();

    // 1. PEM private key headers/footers and inline blocks
    if cur.contains("-----BEGIN ") && cur.contains("PRIVATE KEY-----") {
        return "[REDACTED_PRIVATE_KEY]".to_string();
    }

    // 2. AWS Access Key IDs: AKIA... / ASIA... (20 uppercase alnum chars)
    cur = replace_aws_access_keys(&cur);

    // 3. Bearer tokens
    cur = replace_bearer_tokens(&cur);

    // 4. Telegram bot tokens (<8..10 digits>:<35 token chars>)
    cur = replace_telegram_tokens(&cur);

    // 5. CloudPilot CSRF token literals (cp_csrf_<hex/token>)
    cur = replace_cp_csrf_tokens(&cur);

    // 6. Key=value or "key": "value" for sensitive keys
    cur = replace_sensitive_kv(&cur);

    cur
}

fn replace_aws_access_keys(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 20 <= bytes.len()
            && (bytes[i..].starts_with(b"AKIA") || bytes[i..].starts_with(b"ASIA"))
            && is_token_boundary(if i == 0 { None } else { Some(bytes[i - 1]) })
            && bytes[i + 4..i + 20].iter().all(|&b| is_upper_alnum(b))
            && is_token_boundary(bytes.get(i + 20).copied())
        {
            out.push_str("[REDACTED]");
            i += 20;
        } else if let Some(ch) = line[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn replace_bearer_tokens(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < line.len() {
        if lower[i..].starts_with("bearer ")
            && (i == 0 || !line.as_bytes()[i - 1].is_ascii_alphanumeric())
        {
            let prefix_end = i + "bearer ".len();
            out.push_str(&line[i..prefix_end]);
            let rest = &line[prefix_end..];
            let tok_len = rest
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';'))
                .unwrap_or(rest.len());
            let token = &rest[..tok_len];
            if !is_safe_placeholder(token) {
                out.push_str("[REDACTED]");
            } else {
                out.push_str(token);
            }
            i = prefix_end + tok_len;
        } else if let Some(ch) = line[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn replace_telegram_tokens(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < bytes.len() {
        let mut matched = None;
        if bytes[i].is_ascii_digit()
            && is_token_boundary(if i == 0 { None } else { Some(bytes[i - 1]) })
        {
            let mut j = i;
            while j < bytes.len() && bytes[j].is_ascii_digit() && j - i <= 10 {
                j += 1;
            }
            let digits = j - i;
            if (8..=10).contains(&digits) && j < bytes.len() && bytes[j] == b':' {
                let secret_start = j + 1;
                if secret_start + 35 <= bytes.len()
                    && bytes[secret_start..secret_start + 35]
                        .iter()
                        .all(|&b| is_telegram_token_char(b))
                    && is_token_boundary(bytes.get(secret_start + 35).copied())
                {
                    matched = Some(secret_start + 35);
                }
            }
        }
        if let Some(end) = matched {
            out.push_str("[REDACTED]");
            i = end;
        } else if let Some(ch) = line[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn replace_cp_csrf_tokens(line: &str) -> String {
    const PREFIX: &[u8] = b"cp_csrf_";
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(PREFIX)
            && is_token_boundary(if i == 0 { None } else { Some(bytes[i - 1]) })
        {
            let mut j = i + PREFIX.len();
            while j < bytes.len()
                && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_' || bytes[j] == b'-')
            {
                j += 1;
            }
            let suffix_len = j - (i + PREFIX.len());
            if suffix_len >= 8 {
                out.push_str("[REDACTED]");
                i = j;
                continue;
            }
        }
        if let Some(ch) = line[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn replace_sensitive_kv(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    for key in SENSITIVE_KEYS {
        let mut search_from = 0;
        while let Some(rel_idx) = lower[search_from..].find(key) {
            let idx = search_from + rel_idx;
            let before_ok = is_token_boundary(if idx == 0 {
                None
            } else {
                Some(lower.as_bytes()[idx - 1])
            });
            let after_key = idx + key.len();
            if before_ok {
                let rest = &line[after_key..];
                let trimmed_quotes = rest.trim_start_matches(['"', '\'', ' ']);
                if let Some(sep_rest) = trimmed_quotes
                    .strip_prefix('=')
                    .or_else(|| trimmed_quotes.strip_prefix(':'))
                {
                    let val_start_ws = sep_rest.trim_start();
                    if *key == "authorization"
                        && val_start_ws.to_ascii_lowercase().starts_with("bearer ")
                    {
                        search_from = after_key;
                        continue;
                    }
                    let quoted = val_start_ws.starts_with('"') || val_start_ws.starts_with('\'');
                    let (quote_ch, inner) = if quoted {
                        let q = val_start_ws.chars().next().unwrap_or('"');
                        (Some(q), &val_start_ws[1..])
                    } else {
                        (None, val_start_ws)
                    };
                    let val_len = if let Some(q) = quote_ch {
                        inner.find(q).unwrap_or(inner.len())
                    } else {
                        inner
                            .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '}'))
                            .unwrap_or(inner.len())
                    };
                    let val = &inner[..val_len];
                    if !is_safe_placeholder(val) {
                        let inner_offset = line.len() - inner.len();
                        let mut replaced = String::with_capacity(line.len());
                        replaced.push_str(&line[..inner_offset]);
                        replaced.push_str("[REDACTED]");
                        replaced.push_str(&line[inner_offset + val_len..]);
                        return replace_sensitive_kv(&replaced);
                    }
                }
            }
            search_from = after_key;
        }
    }
    line.to_string()
}

/// Scan a text buffer for unredacted secrets.
#[must_use]
pub fn scan_for_unredacted_secrets(file_label: &str, content: &str) -> Vec<SecretFinding> {
    let mut findings = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        if line.contains("-----BEGIN ") && line.contains("PRIVATE KEY-----") {
            findings.push(SecretFinding {
                file: file_label.to_string(),
                line: line_no,
                kind: "pem_private_key",
            });
        }
        if replace_aws_access_keys(line) != line {
            findings.push(SecretFinding {
                file: file_label.to_string(),
                line: line_no,
                kind: "aws_access_key_id",
            });
        }
        if replace_bearer_tokens(line) != line {
            findings.push(SecretFinding {
                file: file_label.to_string(),
                line: line_no,
                kind: "bearer_token",
            });
        }
        if replace_telegram_tokens(line) != line {
            findings.push(SecretFinding {
                file: file_label.to_string(),
                line: line_no,
                kind: "telegram_bot_token",
            });
        }
        if replace_cp_csrf_tokens(line) != line {
            findings.push(SecretFinding {
                file: file_label.to_string(),
                line: line_no,
                kind: "csrf_token",
            });
        }
        if replace_sensitive_kv(line) != line {
            findings.push(SecretFinding {
                file: file_label.to_string(),
                line: line_no,
                kind: "sensitive_key_value",
            });
        }
    }
    findings
}

/// Recursively scan a directory (e.g., `evidence/`) for any unredacted secret patterns.
pub fn verify_dir_redacted(dir: &Path) -> Result<()> {
    let mut findings = Vec::new();
    scan_dir_recursive(dir, dir, &mut findings)?;
    if !findings.is_empty() {
        let summary: Vec<String> = findings
            .iter()
            .take(5)
            .map(|f| format!("{}:{} ({})", f.file, f.line, f.kind))
            .collect();
        bail!(
            "unredacted secrets detected in {}: {}",
            dir.display(),
            summary.join(", ")
        );
    }
    Ok(())
}

fn scan_dir_recursive(root: &Path, cur: &Path, findings: &mut Vec<SecretFinding>) -> Result<()> {
    for entry in fs::read_dir(cur).with_context(|| format!("reading dir {}", cur.display()))? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            scan_dir_recursive(root, &path, findings)?;
        } else if path.is_file() {
            let bytes = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
            let text = String::from_utf8_lossy(&bytes);
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .to_string();
            findings.extend(scan_for_unredacted_secrets(&rel, &text));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_and_detects_secrets() {
        let raw = "key=AKIAIOSFODNN7EXAMPLE\nAuthorization: Bearer super_secret_token_12345\naws_secret_access_key=\"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\"\n-----BEGIN RSA PRIVATE KEY-----\n";
        let findings = scan_for_unredacted_secrets("test.log", raw);
        assert_eq!(findings.len(), 4);

        let redacted = redact_secrets(raw);
        assert!(!redacted.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!redacted.contains("super_secret_token_12345"));
        assert!(!redacted.contains("wJalrXUtnFEMI"));
        assert!(!redacted.contains("BEGIN RSA PRIVATE KEY"));
        assert!(scan_for_unredacted_secrets("test.log", &redacted).is_empty());
    }

    #[test]
    fn allows_sha256_hashes_without_false_positives() {
        let clean = "requirements_sha256=11e6d6b7408c42738c00155713e4b6215e6cd71e0bc9a067ba3ade050f5a25a8\nAuthorization: Bearer [REDACTED]\n\"aws_secret_access_key\": \"[REDACTED]\"\n";
        assert!(scan_for_unredacted_secrets("manifest.json", clean).is_empty());
    }

    #[test]
    fn redacts_and_detects_csrf_tokens() {
        let raw = "\"csrf_token\": \"cp_csrf_0123456789abcdef0123456789abcdef\"\n\"x_csrf_token\": \"csrf_secret_value_12345\"\nX-CSRF-Token: header_csrf_secret_67890\nleaked bare cp_csrf_fedcba9876543210fedcba9876543210 in log\n";
        let findings = scan_for_unredacted_secrets("manifest.json", raw);
        assert!(
            !findings.is_empty(),
            "expected CSRF token findings in raw input"
        );

        let redacted = redact_secrets(raw);
        assert!(!redacted.contains("cp_csrf_0123456789abcdef0123456789abcdef"));
        assert!(!redacted.contains("csrf_secret_value_12345"));
        assert!(!redacted.contains("header_csrf_secret_67890"));
        assert!(!redacted.contains("cp_csrf_fedcba9876543210fedcba9876543210"));
        assert!(redacted.contains("\"csrf_token\": \"[REDACTED]\""));
        assert!(redacted.contains("\"x_csrf_token\": \"[REDACTED]\""));
        assert!(redacted.contains("X-CSRF-Token: [REDACTED]"));
        assert!(redacted.contains("leaked bare [REDACTED] in log"));
        assert!(
            scan_for_unredacted_secrets("manifest.json", &redacted).is_empty(),
            "expected zero findings after redaction: {redacted}"
        );
    }
}

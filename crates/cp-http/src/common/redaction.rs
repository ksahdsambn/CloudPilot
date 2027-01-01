//! HTTP header and audit summary redaction helpers (`LOG-01`).
//!
//! Ensures credentials, sessions, API tokens, confirmation tokens, private keys,
//! passwords, notification secrets, and full startup scripts never appear in logs
//! or sanitized error messages.

use axum::http::HeaderMap;
use serde_json::Value;
use std::collections::BTreeMap;

/// Replacement placeholder for redacted secrets and sensitive payloads.
pub const REDACTED_VALUE: &str = "[REDACTED]";

/// Exact lowercase header names that must always be redacted.
const SENSITIVE_HEADER_NAMES: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-confirmation-token",
    "x-amz-security-token",
    "x-aws-security-token",
    "x-setup-token",
    "x-bootstrap-token",
    "x-webhook-secret",
];

/// Correlation/safe headers that contain "token"/"key"-like words or IDs but are safe to log.
const SAFE_CORRELATION_HEADERS: &[&str] = &[
    "x-request-id",
    "idempotency-key",
    "last-event-id",
    "content-type",
    "content-length",
    "user-agent",
    "accept",
    "accept-encoding",
    "accept-language",
    "host",
    "origin",
];

/// Normalized (lowercase, hyphens replaced by underscores) JSON key names that must always be redacted.
const SENSITIVE_JSON_KEYS: &[&str] = &[
    "password",
    "new_password",
    "current_password",
    "old_password",
    "rdp_password",
    "smtp_password",
    "passphrase",
    "secret",
    "client_secret",
    "secret_key",
    "secret_access_key",
    "aws_secret_access_key",
    "access_key_secret",
    "session_token",
    "aws_session_token",
    "api_token",
    "access_token",
    "refresh_token",
    "csrf_token",
    "confirmation_token",
    "setup_token",
    "bootstrap_token",
    "invite_token",
    "reset_token",
    "token",
    "bot_token",
    "device_key",
    "api_key",
    "x_api_key",
    "x_confirmation_token",
    "x_csrf_token",
    "authorization",
    "proxy_authorization",
    "cookie",
    "set_cookie",
    "totp_secret",
    "encrypted_secret",
    "recovery_code",
    "recovery_codes",
    "webhook_secret",
    "signing_secret",
    "encryption_key",
    "master_key",
    "backup_key",
    "private_key",
    "private_key_pem",
    "ssh_private_key",
    "cert_key",
    "client_key",
    "user_data",
    "startup_script",
    "launch_script",
    "init_script",
    "cloud_init",
    "webhook_url",
    "smtp_url",
    "database_url",
    "dsn",
];

#[must_use]
fn is_sensitive_header_name(name_lower: &str) -> bool {
    if SAFE_CORRELATION_HEADERS.contains(&name_lower) {
        return false;
    }
    if SENSITIVE_HEADER_NAMES.contains(&name_lower) {
        return true;
    }
    let normalized = name_lower.replace('-', "_");
    normalized.contains("secret")
        || normalized.contains("password")
        || normalized.contains("passwd")
        || normalized.contains("token")
        || normalized.contains("api_key")
        || normalized.contains("private_key")
        || normalized.contains("cookie")
        || normalized.contains("credential")
        || normalized.contains("session")
}

#[must_use]
fn is_sensitive_json_key(key: &str) -> bool {
    let normalized = key.trim().to_ascii_lowercase().replace('-', "_");
    if matches!(
        normalized.as_str(),
        "idempotency_key"
            | "request_id"
            | "aws_request_id"
            | "token_version"
            | "user_token_version"
            | "key_version"
            | "key_pair_name"
            | "ssh_key_id"
            | "equivalence_group_key"
            | "dedup_key"
            | "bucket_key"
            | "token_prefix"
            | "has_user_data"
            | "user_data_sha256"
    ) {
        return false;
    }
    if SENSITIVE_JSON_KEYS.contains(&normalized.as_str()) {
        return true;
    }
    normalized.ends_with("_password")
        || normalized.ends_with("_secret")
        || normalized.ends_with("_token")
        || normalized.ends_with("_private_key")
        || normalized.ends_with("_api_key")
        || normalized.contains("passphrase")
        || normalized.contains("startup_script")
        || normalized.contains("user_data")
}

/// Strip CR/LF control characters from log strings to prevent log injection.
#[must_use]
fn strip_control_chars(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '\r' | '\n' | '\0' => ' ',
            c if c.is_control() => ' ',
            c => c,
        })
        .collect()
}

/// Redact HTTP headers into a sorted map safe for structured logging and audit trails.
///
/// Strips `Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, `X-Confirmation-Token`,
/// `X-CSRF-Token`, and any other credential/secret/token headers.
#[must_use]
pub fn redact_headers(headers: &HeaderMap) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (name, value) in headers {
        let key = name.as_str().to_ascii_lowercase();
        if is_sensitive_header_name(&key) {
            out.insert(key, REDACTED_VALUE.to_string());
            continue;
        }
        let raw_val = value.to_str().unwrap_or("<non-utf8>");
        let redacted_val = if key == "referer" {
            sanitize_url_credentials_and_query(raw_val)
        } else {
            sanitize_audit_summary_str(raw_val)
        };
        out.insert(key, strip_control_chars(&redacted_val));
    }
    out
}

/// Sanitize a JSON audit summary or payload recursively (`before_state`, `after_state`, request bodies).
#[must_use]
pub fn sanitize_audit_summary(summary: &Value) -> Value {
    match summary {
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                if is_sensitive_json_key(k) {
                    out.insert(k.clone(), Value::String(REDACTED_VALUE.to_string()));
                } else {
                    out.insert(k.clone(), sanitize_audit_summary(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(sanitize_audit_summary).collect()),
        Value::String(s) => Value::String(sanitize_audit_summary_str(s)),
        other => other.clone(),
    }
}

/// Sanitize free-form text (audit descriptions, URLs, scripts, headers) by redacting
/// private key PEM blocks, startup scripts, Bearer/Basic/API tokens, AWS keys, URL
/// credentials, and sensitive `key=value` / `Header: value` pairs.
#[must_use]
pub fn sanitize_audit_summary_str(input: &str) -> String {
    if contains_startup_script(input) {
        return redact_startup_scripts(input);
    }
    let mut s = redact_pem_blocks(input);
    s = redact_url_userinfo(&s);
    s = redact_token_prefixes(&s);
    s = redact_kv_secrets(&s);
    s
}

#[must_use]
fn contains_startup_script(input: &str) -> bool {
    let trimmed = input.trim_start();
    trimmed.starts_with("#!/bin/")
        || trimmed.starts_with("#!/usr/bin/")
        || trimmed.starts_with("#cloud-config")
        || trimmed.contains("<powershell>")
        || input.contains("\n#!/bin/")
        || input.contains("\n#!/usr/bin/")
        || input.contains("\n#cloud-config")
}

fn redact_startup_scripts(input: &str) -> String {
    let trimmed = input.trim_start();
    if trimmed.starts_with("#!/bin/")
        || trimmed.starts_with("#!/usr/bin/")
        || trimmed.starts_with("#cloud-config")
        || trimmed.starts_with("<powershell>")
    {
        return REDACTED_VALUE.to_string();
    }

    let mut out = String::with_capacity(input.len());
    let mut skipping_script = false;
    for line in input.lines() {
        let lt = line.trim_start();
        if lt.starts_with("#!/bin/")
            || lt.starts_with("#!/usr/bin/")
            || lt.starts_with("#cloud-config")
            || lt.starts_with("<powershell>")
        {
            if !skipping_script {
                if !out.is_empty() && !out.ends_with('\n') {
                    out.push('\n');
                }
                out.push_str(REDACTED_VALUE);
                skipping_script = true;
            }
            continue;
        }
        if skipping_script {
            if lt.contains("</powershell>") {
                skipping_script = false;
            }
            continue;
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(line);
    }
    let mut cleaned = redact_pem_blocks(&out);
    cleaned = redact_url_userinfo(&cleaned);
    cleaned = redact_token_prefixes(&cleaned);
    cleaned = redact_kv_secrets(&cleaned);
    cleaned
}

fn redact_pem_blocks(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("-----BEGIN ") {
        result.push_str(&rest[..start]);
        let after_start = &rest[start..];
        if let Some(end_marker_pos) = after_start.find("-----END ") {
            let after_end_marker = &after_start[end_marker_pos..];
            if let Some(closing_dashes) = after_end_marker[9..].find("-----") {
                let block_end = end_marker_pos + 9 + closing_dashes + 5;
                result.push_str(REDACTED_VALUE);
                rest = &after_start[block_end..];
                continue;
            }
        }
        result.push_str(REDACTED_VALUE);
        return result;
    }
    result.push_str(rest);
    result
}

fn redact_url_userinfo(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(scheme_pos) = rest.find("://") {
        let after_scheme = &rest[scheme_pos + 3..];
        let auth_end = after_scheme
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\''))
            .unwrap_or(after_scheme.len());
        let authority = &after_scheme[..auth_end];
        if let Some(at_pos) = authority.rfind('@') {
            result.push_str(&rest[..scheme_pos + 3]);
            result.push_str(REDACTED_VALUE);
            result.push('@');
            result.push_str(&authority[at_pos + 1..]);
            rest = &after_scheme[auth_end..];
        } else {
            result.push_str(&rest[..scheme_pos + 3]);
            rest = after_scheme;
        }
    }
    result.push_str(rest);
    result
}

fn sanitize_url_credentials_and_query(raw: &str) -> String {
    let no_creds = redact_url_userinfo(raw);
    redact_kv_secrets(&no_creds)
}

fn redact_token_prefixes(input: &str) -> String {
    let mut s = input.to_string();
    for prefix in [
        "Bearer ", "bearer ", "Basic ", "basic ", "cp_tok_", "AKIA", "ASIA",
    ] {
        s = redact_prefixed_token(&s, prefix);
    }
    s
}

fn redact_prefixed_token(input: &str, prefix: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find(prefix) {
        let boundary_ok = pos == 0
            || !rest[..pos]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
        if !boundary_ok {
            out.push_str(&rest[..pos + prefix.len()]);
            rest = &rest[pos + prefix.len()..];
            continue;
        }
        let after_prefix = &rest[pos + prefix.len()..];
        let tok_len = after_prefix
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')' | ']' | '}')
            })
            .unwrap_or(after_prefix.len());
        if tok_len == 0 {
            out.push_str(&rest[..pos + prefix.len()]);
            rest = after_prefix;
            continue;
        }
        if (prefix == "AKIA" || prefix == "ASIA")
            && (tok_len < 12
                || !after_prefix[..tok_len]
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric()))
        {
            out.push_str(&rest[..pos + prefix.len()]);
            rest = after_prefix;
            continue;
        }
        out.push_str(&rest[..pos]);
        if prefix.ends_with(' ') {
            out.push_str(prefix);
        }
        out.push_str(REDACTED_VALUE);
        rest = &after_prefix[tok_len..];
    }
    out.push_str(rest);
    out
}

fn redact_kv_secrets(input: &str) -> String {
    const KV_KEYS: &[&str] = &[
        "authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-confirmation-token",
        "x-csrf-token",
        "aws_secret_access_key",
        "secret_access_key",
        "session_token",
        "confirmation_token",
        "api_token",
        "access_token",
        "refresh_token",
        "csrf_token",
        "private_key",
        "password",
        "passwd",
        "passphrase",
        "secret",
        "api_key",
        "token",
    ];

    let mut current = input.to_string();
    for key in KV_KEYS {
        current = redact_single_kv_key(&current, key);
    }
    current
}

fn redact_single_kv_key(input: &str, key: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut idx = 0usize;

    while let Some(rel) = lower[idx..].find(key) {
        let pos = idx + rel;
        let before_ok = pos == 0
            || !input[..pos]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
        let after_key_pos = pos + key.len();
        if !before_ok || after_key_pos >= input.len() {
            out.push_str(&input[idx..after_key_pos]);
            idx = after_key_pos;
            continue;
        }

        let after = &input[after_key_pos..];
        let trimmed_after = after.trim_start_matches([' ', '\t']);
        let sep_offset = after.len() - trimmed_after.len();
        let (sep_len, is_header_colon) = if trimmed_after.starts_with('=') {
            (1usize, false)
        } else if trimmed_after.starts_with(':') {
            (1usize, true)
        } else {
            out.push_str(&input[idx..after_key_pos]);
            idx = after_key_pos;
            continue;
        };

        let val_start_in_trimmed = &trimmed_after[sep_len..];
        let val_ws =
            val_start_in_trimmed.len() - val_start_in_trimmed.trim_start_matches([' ', '\t']).len();
        let val_slice = &val_start_in_trimmed[val_ws..];
        if val_slice.is_empty() {
            out.push_str(&input[idx..after_key_pos + sep_offset + sep_len]);
            idx = after_key_pos + sep_offset + sep_len;
            continue;
        }

        let val_len = if let Some(quote) =
            val_slice.chars().next().filter(|c| *c == '"' || *c == '\'')
        {
            val_slice[1..]
                .find(quote)
                .map(|p| p + 2)
                .unwrap_or(val_slice.len())
        } else if is_header_colon {
            val_slice
                .find(['\r', '\n', ',', '"', '\''])
                .unwrap_or(val_slice.len())
        } else {
            val_slice
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '&' | ';' | ',' | '"' | '\'' | ')' | ']' | '}')
                })
                .unwrap_or(val_slice.len())
        };

        let prefix_end = after_key_pos + sep_offset + sep_len + val_ws;
        out.push_str(&input[idx..prefix_end]);
        out.push_str(REDACTED_VALUE);
        idx = prefix_end + val_len;
    }

    out.push_str(&input[idx..]);
    out
}

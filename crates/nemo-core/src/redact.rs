#![deny(warnings, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Motor unico de redaccion determinista de secretos para toda salida y log de `nemo-gate`.
//! Sin dependencias externas ni backtracking: escaneo lineal O(n).

use serde_json::Value;
use std::borrow::Cow;

const PREFIX_RULES: &[(&str, &str, usize)] = &[
    ("sb_secret_", "[REDACTED:sb_secret]", 16),
    ("sbp_", "[REDACTED:sbp]", 16),
    ("APP_USR-", "[REDACTED:mp_token]", 16),
    ("TEST-", "[REDACTED:mp_token]", 16),
    ("cfut_", "[REDACTED:cfut]", 16),
    ("tskey-", "[REDACTED:tskey]", 16),
    ("github_pat_", "[REDACTED:gh_token]", 20),
    ("ghp_", "[REDACTED:gh_token]", 16),
    ("gho_", "[REDACTED:gh_token]", 16),
    ("ghu_", "[REDACTED:gh_token]", 16),
    ("ghs_", "[REDACTED:gh_token]", 16),
    ("ghr_", "[REDACTED:gh_token]", 16),
    ("EAA", "[REDACTED:meta_token]", 20),
    ("eyJhbGci", "[REDACTED:jwt]", 12),
];

const SENSITIVE_JSON_KEYS: &[&str] = &[
    "token",
    "secret",
    "password",
    "authorization",
    "cookie",
    "api_key",
    "access_token",
    "refresh_token",
    "app_secret",
    "service_role",
];

const STRUCTURAL_HEX_KEYS: &[&str] = &["sha256", "commit", "tree_sha", "head_sha", "prev_hash", "entry_hash"];

fn is_tok_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

fn is_auth_val_byte(b: u8) -> bool {
    !b.is_ascii_whitespace() && !matches!(b, b'&' | b'"' | b'\'' | b'<' | b'>' | b',' | b'}' | b')')
}

fn redact_pem_blocks(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("-----BEGIN ") {
        out.push_str(&rest[..start]);
        let after = &rest[start..];
        if let Some(hdr_end) = after.find("PRIVATE KEY-----") {
            let search_from = hdr_end + "PRIVATE KEY-----".len();
            if let Some(end_rel) = after[search_from..].find("-----END ") {
                let end_start = search_from + end_rel;
                if let Some(tail) = after[end_start..].find("-----") {
                    let after_end = &after[end_start + tail + 5..];
                    if let Some(close) = after_end.find("-----") {
                        out.push_str("[REDACTED:pem_key]");
                        rest = &after_end[close + 5..];
                        continue;
                    }
                }
            }
        }
        out.push_str("-----BEGIN ");
        rest = &rest[start + 11..];
    }
    out.push_str(rest);
    out
}

fn redact_postgres_uris(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    let bytes = input.as_bytes();
    while i < bytes.len() {
        let rem = &input[i..];
        let scheme_len = if rem.starts_with("postgresql://") {
            13
        } else if rem.starts_with("postgres://") {
            11
        } else {
            0
        };
        if scheme_len > 0 {
            let after = &rem[scheme_len..];
            let end = after
                .bytes()
                .position(|b| b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b'>'))
                .unwrap_or(after.len());
            let authority = &after[..end];
            if let Some(at) = authority.find('@') {
                if authority[..at].contains(':') {
                    out.push_str(&rem[..scheme_len]);
                    out.push_str("[REDACTED:pg_cred]@");
                    i += scheme_len + at + 1;
                    continue;
                }
            }
        }
        if let Some(ch) = rem.chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn match_jwt(s: &str) -> Option<usize> {
    if !s.starts_with("eyJ") {
        return None;
    }
    let end = s.bytes().take_while(|&b| is_tok_byte(b)).count();
    let cand = &s[..end];
    let mut parts = cand.split('.');
    let (Some(p1), Some(p2), Some(p3), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return None;
    };
    if p1.len() >= 10 && p2.len() >= 10 && p3.len() >= 10 {
        Some(end)
    } else {
        None
    }
}

fn match_hex64(full: &str, idx: usize) -> Option<usize> {
    if idx > 0 && full.as_bytes()[idx - 1].is_ascii_alphanumeric() {
        return None;
    }
    let rem = &full[idx..];
    let len = rem.bytes().take_while(|b| b.is_ascii_hexdigit()).count();
    if len == 64 && rem.as_bytes().get(64).is_none_or(|b| !b.is_ascii_alphanumeric()) {
        Some(64)
    } else {
        None
    }
}

fn match_auth_param(rem: &str) -> Option<(usize, &'static str)> {
    let lower_prefix: String = rem.chars().take(18).collect::<String>().to_ascii_lowercase();
    if lower_prefix.starts_with("bearer ") {
        let val = &rem[7..];
        let vlen = val.bytes().take_while(|&b| is_auth_val_byte(b)).count();
        if vlen >= 8 {
            return Some((7 + vlen, "Bearer [REDACTED]"));
        }
    }
    for key in ["access_token=", "appsecret_proof=", "api_key=", "secret="] {
        if lower_prefix.starts_with(key) {
            let val = &rem[key.len()..];
            let vlen = val.bytes().take_while(|&b| is_auth_val_byte(b)).count();
            if vlen >= 8 {
                return Some((key.len() + vlen, "[REDACTED:auth_param]"));
            }
        }
    }
    None
}

/// Redacta secretos conocidos en texto plano. Devuelve `Cow::Borrowed` si no hubo cambios.
pub fn redact_text(input: &str) -> Cow<'_, str> {
    let step1 = if input.contains("PRIVATE KEY-----") {
        redact_pem_blocks(input)
    } else {
        String::new()
    };
    let s1 = if step1.is_empty() { input } else { step1.as_str() };
    let step2 = if s1.contains("postgres://") || s1.contains("postgresql://") {
        redact_postgres_uris(s1)
    } else {
        String::new()
    };
    let src = if step2.is_empty() { s1 } else { step2.as_str() };

    let mut out = String::with_capacity(src.len());
    let mut changed = !step1.is_empty() || !step2.is_empty();
    let mut i = 0;
    let bytes = src.as_bytes();

    while i < bytes.len() {
        let rem = &src[i..];
        if let Some((consumed, repl)) = match_auth_param(rem) {
            out.push_str(repl);
            i += consumed;
            changed = true;
            continue;
        }
        if let Some(jwt_len) = match_jwt(rem) {
            out.push_str("[REDACTED:jwt]");
            i += jwt_len;
            changed = true;
            continue;
        }
        let mut matched_prefix = false;
        for &(prefix, repl, min_tail) in PREFIX_RULES {
            if let Some(after_prefix) = rem.strip_prefix(prefix) {
                let tail_len = after_prefix
                    .bytes()
                    .take_while(|&b| is_tok_byte(b))
                    .count();
                if tail_len >= min_tail {
                    out.push_str(repl);
                    i += prefix.len() + tail_len;
                    changed = true;
                    matched_prefix = true;
                    break;
                }
            }
        }
        if matched_prefix {
            continue;
        }
        if let Some(hex_len) = match_hex64(src, i) {
            out.push_str("[REDACTED:hex64]");
            i += hex_len;
            changed = true;
            continue;
        }
        if let Some(ch) = rem.chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    if changed {
        Cow::Owned(out)
    } else {
        Cow::Borrowed(input)
    }
}

/// Redacta secretos en un slice de bytes (UTF-8 lossy).
pub fn redact_bytes(input: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(input);
    redact_text(&text).into_owned().into_bytes()
}

/// Redacta recursivamente un `serde_json::Value` (claves sensibles y patrones en strings).
pub fn redact_json_value(v: &mut Value) {
    match v {
        Value::String(s) => {
            if let Cow::Owned(redacted) = redact_text(s) {
                *s = redacted;
            }
        }
        Value::Array(items) => {
            for item in items {
                redact_json_value(item);
            }
        }
        Value::Object(map) => {
            for (k, val) in map.iter_mut() {
                let lower = k.to_ascii_lowercase();
                if STRUCTURAL_HEX_KEYS.iter().any(|&sk| sk == lower) {
                    continue;
                }
                if SENSITIVE_JSON_KEYS.iter().any(|&sk| lower.contains(sk)) {
                    *val = Value::String("[REDACTED:key]".to_string());
                } else {
                    redact_json_value(val);
                }
            }
        }
        _ => {}
    }
}

/// Redactor incremental con solapamiento de 512 bytes para evitar fugas entre chunks.
pub struct StreamingRedactor {
    overlap: usize,
    pending: String,
}

impl Default for StreamingRedactor {
    fn default() -> Self {
        Self::new(512)
    }
}

impl StreamingRedactor {
    pub fn new(overlap: usize) -> Self {
        Self {
            overlap: overlap.max(128),
            pending: String::new(),
        }
    }

    pub fn push_chunk(&mut self, chunk: &str) -> String {
        self.pending.push_str(chunk);
        if self.pending.len() <= self.overlap * 2 {
            return String::new();
        }
        let mut split = self.pending.len() - self.overlap;
        while split > 0 && !self.pending.is_char_boundary(split) {
            split -= 1;
        }
        let redacted = redact_text(&self.pending).into_owned();
        if redacted.len() <= self.overlap {
            self.pending = redacted;
            return String::new();
        }
        let mut emit_end = redacted.len() - self.overlap;
        while emit_end > 0 && !redacted.is_char_boundary(emit_end) {
            emit_end -= 1;
        }
        let emit = redacted[..emit_end].to_string();
        self.pending = redacted[emit_end..].to_string();
        emit
    }

    pub fn finish(mut self) -> String {
        if self.pending.is_empty() {
            return String::new();
        }
        let out = redact_text(&self.pending).into_owned();
        self.pending.clear();
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_all_required_secret_patterns() {
        let sb = format!("{}{}", "sb_secret_", "0".repeat(20));
        let mp = format!("{}{}", "APP_USR-", "1234567890-abcdef-1234");
        let mp_t = format!("{}{}", "TEST-", "1234567890-abcdef-5678");
        let cf = format!("{}{}", "cfut_", "abcdefghijklmnopqrstuvwxyz");
        let ts = format!("{}{}", "tskey-", "auth-1234567890abcdef");
        let pg = "postgres://admin:superpass123@127.0.0.1:5432/db";
        let hex64 = "a".repeat(64);
        let jwt = format!("eyJhbGciOiJIUzI1NiJ9.{}.{}", "B".repeat(14), "C".repeat(14));
        let input = format!("{sb} {mp} {mp_t} {cf} {ts} {pg} {hex64} {jwt} Bearer tok123456789");
        let clean = redact_text(&input);
        for raw in [&sb, &mp, &mp_t, &cf, &ts, "superpass123", &hex64, &jwt, "tok123456789"] {
            assert!(!clean.contains(raw), "fuga detectada para {raw} en {clean}");
        }
    }

    #[test]
    fn streaming_redactor_catches_split_token() {
        let tok = format!("{}{}", "sb_secret_", "1".repeat(20));
        let (p1, p2) = tok.split_at(12);
        let mut sr = StreamingRedactor::new(128);
        let mut out = String::new();
        out.push_str(&sr.push_chunk(&format!("{} {p1}", "x".repeat(300))));
        out.push_str(&sr.push_chunk(&format!("{p2} end")));
        out.push_str(&sr.finish());
        assert!(out.contains("[REDACTED:sb_secret]"));
        assert!(!out.contains(&tok));
    }

    #[test]
    fn redact_json_preserves_structural_sha256_and_masks_secret_keys() {
        let mut v = serde_json::json!({
            "sha256": "a".repeat(64),
            "access_token": "plain_secret_value"
        });
        redact_json_value(&mut v);
        assert_eq!(v.get("sha256").and_then(Value::as_str), Some("a".repeat(64).as_str()));
        assert_eq!(v.get("access_token").and_then(Value::as_str), Some("[REDACTED:key]"));
    }
}

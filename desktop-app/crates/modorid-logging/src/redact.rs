//! Pure-Rust defense-in-depth redaction scrubber (zero `regex` dependency).

use crate::schema::{LogErrorCode, LoggingError, SanitizedLogEvent};

/// Result of scrubbing arbitrary diagnostic text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactionResult {
    pub text: String,
    pub redactions: usize,
}

const SECRET_KEYS: &[&str] = &[
    "clipboard_text",
    "authorization",
    "refresh_token",
    "access_token",
    "oauth_token",
    "private_key",
    "ble_secret",
    "clipboard",
    "passcode",
    "password",
    "id_token",
    "api_key",
    "passwd",
    "cookie",
    "secret",
    "token",
    "key",
    "pin",
];

/// Deterministically scrubs sensitive secrets and identifiers from `input`:
/// - PEM private-key blocks (closed and unclosed)
/// - ASCII control characters
/// - `Bearer` / `Basic` authorization tokens
/// - Credential key/value pairs (`token=`, `password=`, `secret=`, `key=`, `authorization:`, etc.)
/// - JWTs (`eyJ...`) and bare Google OAuth `ya29.` tokens
/// - Email addresses
/// - IPv6 literals (including link-local `fe80::1%12`)
/// - MAC addresses (`aa:bb:cc:dd:ee:ff` / `aa-bb-cc-dd-ee-ff`)
/// - IPv4 literals (preserving 3-part semver such as `1.2.3`)
/// - Standalone hex blobs (`>= 32` hex digits)
pub fn redact_sensitive_text(input: &str) -> RedactionResult {
    let mut redactions = 0usize;

    let step1 = redact_pem_blocks(input, &mut redactions);
    let step2 = strip_control_chars(&step1);
    let step3 = redact_auth_schemes(&step2, &mut redactions);
    let step4 = redact_kv_secrets(&step3, &mut redactions);
    let step5 = redact_jwts(&step4, &mut redactions);
    let step6 = redact_ya29_tokens(&step5, &mut redactions);
    let step7 = redact_ipv6(&step6, &mut redactions);
    let step8 = redact_macs(&step7, &mut redactions);
    let step9 = redact_ipv4(&step8, &mut redactions);
    let step10 = redact_emails(&step9, &mut redactions);
    let step11 = redact_long_hex(&step10, &mut redactions);

    RedactionResult {
        text: step11,
        redactions,
    }
}

/// Validates a raw JSONL log line strictly against `SanitizedLogEvent`
/// (`#[serde(deny_unknown_fields)]`), re-scrubs `error_code`, and re-serializes deterministically.
pub fn scrub_json_line(raw_line: &str) -> Result<(String, usize), LoggingError> {
    let trimmed = raw_line.trim_end_matches(['\r', '\n']).trim();
    if trimmed.is_empty() {
        return Err(LoggingError::SchemaRejected);
    }

    let event: SanitizedLogEvent =
        serde_json::from_str(trimmed).map_err(|_| LoggingError::SchemaRejected)?;
    event.validate()?;

    let mut redactions = 0usize;
    if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(trimmed) {
        if let Some(serde_json::Value::String(raw_err)) = map.get("error_code") {
            let (_, count) = LogErrorCode::sanitize(raw_err);
            redactions += count;
        }
    }

    let clean = serde_json::to_string(&event).map_err(|_| LoggingError::SerializationFailed)?;
    Ok((clean, redactions))
}

fn redact_pem_blocks(input: &str, count: &mut usize) -> String {
    let lower = input.to_ascii_lowercase();
    let begin_marker = "-----begin ";
    let end_marker = "-----end ";

    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;

    while let Some(rel_start) = lower[cursor..].find(begin_marker) {
        let start = cursor + rel_start;
        let header_search = start + begin_marker.len();
        let Some(rel_hdr_end) = lower[header_search..].find("-----") else {
            break;
        };
        let hdr_end = header_search + rel_hdr_end + 5;
        let header_label = &lower[header_search..header_search + rel_hdr_end];
        if !header_label.contains("private key") {
            out.push_str(&input[cursor..hdr_end]);
            cursor = hdr_end;
            continue;
        }

        out.push_str(&input[cursor..start]);
        out.push_str("[REDACTED_PEM]");
        *count += 1;

        let mut scan = hdr_end;
        let mut closed = false;
        while let Some(rel_end) = lower[scan..].find(end_marker) {
            let end_start = scan + rel_end;
            let label_start = end_start + end_marker.len();
            if let Some(rel_close) = lower[label_start..].find("-----") {
                let end_label = &lower[label_start..label_start + rel_close];
                let after_end = label_start + rel_close + 5;
                if end_label.contains("private key") {
                    cursor = after_end;
                    closed = true;
                    break;
                }
                scan = after_end;
            } else {
                break;
            }
        }
        if !closed {
            // Unclosed PEM header block: discard the remainder so truncated key bytes never leak.
            return out;
        }
    }

    out.push_str(&input[cursor..]);
    out
}

fn strip_control_chars(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut last_was_ctrl_space = false;

    for ch in input.chars() {
        let code = ch as u32;
        if code <= 0x1F || code == 0x7F {
            if matches!(ch, '\n' | '\r' | '\t') {
                if !last_was_ctrl_space && !out.ends_with(' ') {
                    out.push(' ');
                }
                last_was_ctrl_space = true;
            }
        } else {
            out.push(ch);
            last_was_ctrl_space = false;
        }
    }

    out
}

fn redact_auth_schemes(input: &str, count: &mut usize) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if is_word_left_boundary(bytes, i) {
            if let Some(scheme_len) = match_prefix_ci(&bytes[i..], &[b"bearer", b"basic"]) {
                let mut ws = i + scheme_len;
                let ws_start = ws;
                while ws < bytes.len() && bytes[ws] == b' ' {
                    ws += 1;
                }
                if ws > ws_start && ws < bytes.len() {
                    let tok_start = ws;
                    let mut tok_end = tok_start;
                    while tok_end < bytes.len() && is_auth_token_byte(bytes[tok_end]) {
                        tok_end += 1;
                    }
                    if tok_end == tok_start
                        && bytes[tok_start..].starts_with(b"[REDACTED_TOKEN]")
                    {
                        let end = tok_start + "[REDACTED_TOKEN]".len();
                        out.push_str(&input[i..end]);
                        i = end;
                        continue;
                    }
                    if tok_end > tok_start {
                        out.push_str("Bearer [REDACTED_TOKEN]");
                        *count += 1;
                        i = tok_end;
                        continue;
                    }
                }
            }
        }
        let ch = input[i..].chars().next().expect("valid utf8 boundary");
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn redact_kv_secrets(input: &str, count: &mut usize) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if is_ident_left_boundary(bytes, i) {
            if let Some(key_len) = match_secret_key(&bytes[i..]) {
                let mut p = i + key_len;
                while p < bytes.len() && bytes[p] == b' ' {
                    p += 1;
                }
                if p < bytes.len() && (bytes[p] == b'=' || bytes[p] == b':') {
                    p += 1;
                    while p < bytes.len() && bytes[p] == b' ' {
                        p += 1;
                    }
                    if p < bytes.len() {
                        let (val_end, already_redacted) = scan_kv_value(bytes, p, &bytes[i..i + key_len]);
                        if val_end > p {
                            let matched_key = &input[i..i + key_len];
                            if already_redacted {
                                out.push_str(matched_key);
                                out.push_str("=[REDACTED]");
                            } else {
                                out.push_str(matched_key);
                                out.push_str("=[REDACTED]");
                                *count += 1;
                            }
                            i = val_end;
                            continue;
                        }
                    }
                }
            }
        }
        let ch = input[i..].chars().next().expect("valid utf8 boundary");
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn match_secret_key(slice: &[u8]) -> Option<usize> {
    for &key in SECRET_KEYS {
        let kb = key.as_bytes();
        if slice.len() > kb.len() && slice[..kb.len()].eq_ignore_ascii_case(kb) {
            let next = slice[kb.len()];
            if matches!(next, b'=' | b':' | b' ') {
                return Some(kb.len());
            }
        }
    }
    None
}

fn scan_kv_value(bytes: &[u8], start: usize, key: &[u8]) -> (usize, bool) {
    let first = bytes[start];
    if first == b'"' || first == b'\'' {
        let quote = first;
        let mut p = start + 1;
        let mut escaped = false;
        while p < bytes.len() {
            let b = bytes[p];
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == quote {
                let inner = &bytes[start + 1..p];
                return (p + 1, inner == b"[REDACTED]");
            }
            p += 1;
        }
        return (bytes.len(), false);
    }

    // Recognize exact already-emitted redaction markers so repeated passes stay idempotent.
    if let Some(marker_len) = match_redaction_marker(&bytes[start..]) {
        let after = start + marker_len;
        if after == bytes.len() || is_kv_delimiter(bytes[after]) {
            return (after, true);
        }
    }

    // Consume `Bearer <token>` / `Basic <token>` completely when key is `authorization`.
    if key.eq_ignore_ascii_case(b"authorization") {
        if let Some(scheme_len) = match_prefix_ci(&bytes[start..], &[b"bearer", b"basic"]) {
            let mut ws = start + scheme_len;
            while ws < bytes.len() && bytes[ws] == b' ' {
                ws += 1;
            }
            if ws < bytes.len() {
                if let Some(marker_len) = match_redaction_marker(&bytes[ws..]) {
                    let after = ws + marker_len;
                    if after == bytes.len() || is_kv_delimiter(bytes[after]) {
                        return (after, false);
                    }
                }
                let mut end = ws;
                while end < bytes.len() && !is_kv_delimiter(bytes[end]) {
                    end += 1;
                }
                return (end, false);
            }
        }
    }

    let mut end = start;
    while end < bytes.len() && !is_kv_delimiter(bytes[end]) {
        end += 1;
    }
    (end, false)
}

fn match_redaction_marker(slice: &[u8]) -> Option<usize> {
    const MARKERS: &[&[u8]] = &[
        b"[REDACTED]",
        b"[REDACTED_TOKEN]",
        b"[REDACTED_JWT]",
        b"[REDACTED_PEM]",
        b"[REDACTED_EMAIL]",
        b"[REDACTED_MAC]",
        b"[REDACTED_IP]",
        b"[REDACTED_HEX]",
    ];
    for &marker in MARKERS {
        if slice.starts_with(marker) {
            return Some(marker.len());
        }
    }
    None
}

fn is_kv_delimiter(b: u8) -> bool {
    matches!(
        b,
        b' ' | b',' | b';' | b'&' | b'}' | b']' | b')' | b'"' | b'\''
    )
}

fn redact_jwts(input: &str, count: &mut usize) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i..].starts_with(b"eyJ")
            && (i == 0 || !is_base64url_byte(bytes[i - 1]))
        {
            if let Some(end) = match_jwt(&bytes[i..]) {
                out.push_str("[REDACTED_JWT]");
                *count += 1;
                i += end;
                continue;
            }
        }
        let ch = input[i..].chars().next().expect("valid utf8 boundary");
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn match_jwt(slice: &[u8]) -> Option<usize> {
    let mut p = 0usize;
    while p < slice.len() && is_base64url_byte(slice[p]) {
        p += 1;
    }
    let seg1_len = p;
    if seg1_len < 3 || p >= slice.len() || slice[p] != b'.' {
        return None;
    }
    p += 1;

    let seg2_start = p;
    while p < slice.len() && is_base64url_byte(slice[p]) {
        p += 1;
    }
    if p - seg2_start < 3 || p >= slice.len() || slice[p] != b'.' {
        return None;
    }
    p += 1;

    let seg3_start = p;
    while p < slice.len() && is_base64url_byte(slice[p]) {
        p += 1;
    }
    if p - seg3_start < 1 {
        return None;
    }
    Some(p)
}

fn redact_ya29_tokens(input: &str, count: &mut usize) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i..].starts_with(b"ya29.") && is_non_alnum_left_boundary(bytes, i) {
            let mut end = i + 5;
            while end < bytes.len() && is_oauth_token_byte(bytes[end]) {
                end += 1;
            }
            if end > i + 5 {
                out.push_str("[REDACTED_TOKEN]");
                *count += 1;
                i = end;
                continue;
            }
        }
        let ch = input[i..].chars().next().expect("valid utf8 boundary");
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn redact_emails(input: &str, count: &mut usize) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if is_email_local_byte(bytes[i])
            && (i == 0 || !is_email_local_byte(bytes[i - 1]))
        {
            if let Some(end) = match_email(&bytes[i..]) {
                out.push_str("[REDACTED_EMAIL]");
                *count += 1;
                i += end;
                continue;
            }
        }
        let ch = input[i..].chars().next().expect("valid utf8 boundary");
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn match_email(slice: &[u8]) -> Option<usize> {
    let mut p = 0usize;
    while p < slice.len() && is_email_local_byte(slice[p]) {
        p += 1;
    }
    if p == 0 || slice[0] == b'.' || slice[p - 1] == b'.' {
        return None;
    }
    if p >= slice.len() || slice[p] != b'@' {
        return None;
    }
    p += 1;

    let domain_start = p;
    while p < slice.len() && is_email_domain_byte(slice[p]) {
        p += 1;
    }
    // Strip trailing dot (sentence punctuation after an email address).
    while p > domain_start && slice[p - 1] == b'.' {
        p -= 1;
    }
    let domain = &slice[domain_start..p];
    if domain.is_empty() || domain[0] == b'-' || domain[domain.len() - 1] == b'-' {
        return None;
    }
    let mut dot_count = 0usize;
    let mut prev_dot = false;
    let mut last_dot = 0usize;
    for (idx, &b) in domain.iter().enumerate() {
        if b == b'.' {
            if prev_dot {
                return None;
            }
            dot_count += 1;
            last_dot = idx;
            prev_dot = true;
        } else {
            prev_dot = false;
        }
    }
    if dot_count == 0 {
        return None;
    }
    let tld = &domain[last_dot + 1..];
    if !(2..=24).contains(&tld.len()) || !tld.iter().all(u8::is_ascii_alphabetic) {
        return None;
    }
    Some(p)
}

fn redact_ipv6(input: &str, count: &mut usize) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if (bytes[i].is_ascii_hexdigit() || bytes[i] == b':')
            && is_ipv6_left_boundary(bytes, i)
        {
            if let Some(end) = match_ipv6(&bytes[i..]) {
                out.push_str("[REDACTED_IP]");
                *count += 1;
                i += end;
                continue;
            }
        }
        let ch = input[i..].chars().next().expect("valid utf8 boundary");
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn is_ipv6_left_boundary(bytes: &[u8], i: usize) -> bool {
    i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b':')
}

fn match_ipv6(slice: &[u8]) -> Option<usize> {
    let mut p = 0usize;
    while p < slice.len() && (slice[p].is_ascii_hexdigit() || slice[p] == b':' || slice[p] == b'.') {
        p += 1;
    }
    let addr_end = p;
    let addr = &slice[..addr_end];
    if !addr.contains(&b':') || !is_valid_ipv6_addr(addr) {
        return None;
    }

    // Optional zone identifier such as `%12` or `%eth0` on link-local addresses.
    let mut total_end = addr_end;
    if total_end < slice.len() && slice[total_end] == b'%' {
        let zone_start = total_end + 1;
        let mut z = zone_start;
        while z < slice.len() && is_zone_byte(slice[z]) {
            z += 1;
        }
        if z > zone_start {
            total_end = z;
        }
    }

    if total_end < slice.len()
        && (slice[total_end].is_ascii_alphanumeric() || slice[total_end] == b':')
    {
        return None;
    }
    Some(total_end)
}

fn is_valid_ipv6_addr(bytes: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(bytes) else {
        return false;
    };
    if s.contains(":::") {
        return false;
    }
    let (addr, has_v4_tail) = if let Some(last_colon) = s.rfind(':') {
        let tail = &s[last_colon + 1..];
        if tail.contains('.') {
            if !is_valid_ipv4_str(tail) {
                return false;
            }
            let prefix = if last_colon > 0 && s.as_bytes()[last_colon - 1] == b':' {
                &s[..=last_colon]
            } else {
                &s[..last_colon]
            };
            (prefix, true)
        } else {
            (s, false)
        }
    } else {
        return false;
    };

    let v4_groups = usize::from(has_v4_tail) * 2;
    if let Some((left, right)) = addr.split_once("::") {
        if right.contains("::") {
            return false;
        }
        let left_groups = if left.is_empty() {
            Vec::new()
        } else {
            left.split(':').collect()
        };
        let right_groups = if right.is_empty() {
            Vec::new()
        } else {
            right.split(':').collect()
        };
        let total = left_groups.len() + right_groups.len() + v4_groups;
        // Require at least one explicit group so bare `::` never false-triggers.
        if total == 0 || total > 7 {
            return false;
        }
        left_groups.into_iter().all(is_valid_hextet)
            && right_groups.into_iter().all(is_valid_hextet)
    } else {
        let groups: Vec<&str> = addr.split(':').collect();
        groups.len() + v4_groups == 8 && groups.into_iter().all(is_valid_hextet)
    }
}

fn is_valid_hextet(g: &str) -> bool {
    (1..=4).contains(&g.len()) && g.bytes().all(|b| b.is_ascii_hexdigit())
}

fn redact_macs(input: &str, count: &mut usize) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if i + 17 <= bytes.len() && is_non_alnum_left_boundary(bytes, i) {
            let cand = &bytes[i..i + 17];
            let sep = cand[2];
            if (sep == b':' || sep == b'-') && is_mac_address(cand, sep) {
                let left_ok = i == 0 || !(bytes[i - 1] == sep && i >= 2 && bytes[i - 2].is_ascii_hexdigit());
                let right_ok = i + 17 == bytes.len()
                    || !(bytes[i + 17].is_ascii_alphanumeric()
                        || (bytes[i + 17] == sep
                            && i + 18 < bytes.len()
                            && bytes[i + 18].is_ascii_hexdigit()));
                if left_ok && right_ok {
                    out.push_str("[REDACTED_MAC]");
                    *count += 1;
                    i += 17;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().expect("valid utf8 boundary");
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn is_mac_address(cand: &[u8], sep: u8) -> bool {
    if cand.len() != 17 {
        return false;
    }
    for group in 0..6 {
        let off = group * 3;
        if !cand[off].is_ascii_hexdigit() || !cand[off + 1].is_ascii_hexdigit() {
            return false;
        }
        if group < 5 && cand[off + 2] != sep {
            return false;
        }
    }
    true
}

fn redact_ipv4(input: &str, count: &mut usize) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i].is_ascii_digit()
            && is_non_alnum_left_boundary(bytes, i)
            && (i == 0 || bytes[i - 1] != b'.')
        {
            let mut end = i;
            while end < bytes.len() && (bytes[end].is_ascii_digit() || bytes[end] == b'.') {
                end += 1;
            }
            // Preserve trailing sentence punctuation (e.g. `192.168.1.42.`).
            while end > i && bytes[end - 1] == b'.' {
                end -= 1;
            }
            let right_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
            if right_ok {
                if let Ok(cand) = std::str::from_utf8(&bytes[i..end]) {
                    if is_valid_ipv4_str(cand) {
                        out.push_str("[REDACTED_IP]");
                        *count += 1;
                        i = end;
                        continue;
                    }
                }
            }
        }
        let ch = input[i..].chars().next().expect("valid utf8 boundary");
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn is_valid_ipv4_str(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    parts.into_iter().all(|part| {
        (1..=3).contains(&part.len())
            && part.bytes().all(|b| b.is_ascii_digit())
            && part.parse::<u16>().is_ok_and(|octet| octet <= 255)
    })
}

fn redact_long_hex(input: &str, count: &mut usize) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i].is_ascii_hexdigit() && is_non_alnum_left_boundary(bytes, i) {
            let mut end = i;
            while end < bytes.len() && bytes[end].is_ascii_hexdigit() {
                end += 1;
            }
            let right_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
            if right_ok && end - i >= 32 {
                out.push_str("[REDACTED_HEX]");
                *count += 1;
                i = end;
                continue;
            }
            out.push_str(&input[i..end]);
            i = end;
            continue;
        }
        let ch = input[i..].chars().next().expect("valid utf8 boundary");
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn match_prefix_ci(slice: &[u8], prefixes: &[&[u8]]) -> Option<usize> {
    for &p in prefixes {
        if slice.len() >= p.len() && slice[..p.len()].eq_ignore_ascii_case(p) {
            return Some(p.len());
        }
    }
    None
}

fn is_word_left_boundary(bytes: &[u8], i: usize) -> bool {
    i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_')
}

fn is_ident_left_boundary(bytes: &[u8], i: usize) -> bool {
    is_word_left_boundary(bytes, i)
}

fn is_non_alnum_left_boundary(bytes: &[u8], i: usize) -> bool {
    i == 0 || !bytes[i - 1].is_ascii_alphanumeric()
}

fn is_auth_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'~' | b'+' | b'/' | b'=' | b'-')
}

fn is_base64url_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')
}

fn is_oauth_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
}

fn is_email_local_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

fn is_email_domain_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')
}

fn is_zone_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')
}

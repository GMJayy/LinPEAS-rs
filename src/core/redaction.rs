//! Credential redaction engine — single source of truth for masking secret
//! values in rendered audit lines (v0.2.4 rewrite of the v0.2.3 spans
//! engine that lived in `modules/secrets.rs`).
//!
//! Design contract (triage round 4):
//! - **Targeted redaction**: only the value of a semantically-credential
//!   key is masked. Keys like `Host`, `Content-Type`, `action`,
//!   `max_tokens`, `model`, `tokenizer`, `username` stay visible —
//!   over-masking is treated as a regression equal to leaking.
//! - **Word-boundary key matching**: `tokenizer` is NOT `token`;
//!   `max_tokens` is NOT `token`. Keys split on `_`/`-`/`.` into words; a
//!   word equal to a credential key (or an exact key match, or a long
//!   credential word as suffix for glued forms like `PGPASSWORD`) triggers.
//! - The key itself is NEVER masked — only the value, rendered as
//!   `«N chars masked»`, consistent with the rest of the output.
//! - Separators handled: `key=value`, `key = value`, `key: value`,
//!   `key : value`, `--key value`, `--key=value`, `"key": "value"`,
//!   `'key': 'value'`, `?token=...` query params, `Bearer VALUE`,
//!   `curl -u user:pass`, URI `user:pass@host`.
//! - When in doubt, do NOT redact: bare words (`password`, `token`) and
//!   space-separated non-env forms (`password policy …`) stay untouched.

use crate::core::entropy;
use crate::core::sensitive_keys;

/// Keys whose value is credential material (word-boundary matched, lower
/// case). The key itself is never printed masked — only its value.
pub const CRED_KEYS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "pass",
    "passphrase",
    "secret",
    "token",
    "api_key",
    "apikey",
    "api-key",
    "auth",
    "authorization",
    "bearer",
    "access_token",
    "refresh_token",
    "private_key",
    "client_secret",
    "credential",
];

/// Keys that may contain credential words yet are settings or context, not
/// secrets (`auth_type=oauth2`, `max_tokens=1024`). Checked BEFORE the
/// credential match and override it.
pub const SAFE_KEYS: &[&str] = &[
    "host",
    "hostname",
    "user-agent",
    "user_agent",
    "content-type",
    "content_type",
    "accept",
    "referer",
    "referrer",
    "origin",
    "action",
    "method",
    "mode",
    "type",
    "format",
    "max_tokens",
    "max-tokens",
    "temperature",
    "model",
    "stream",
    "url",
    "path",
    "endpoint",
    "username",
    "num_chars",
    "length",
    "count",
    "tokenizer",
    "auth_type",
    "auth_method",
    "token_count",
    "password_length",
    "secret_name",
    // dash variants — normalize_key keeps '-', so `auth-method=basic` must
    // be exempted exactly like its underscore twin.
    "auth-method",
    "token-count",
    "password-length",
    "secret-name",
];

/// Credential words long enough to be unambiguous as a SUFFIX of a glued
/// key (`PGPASSWORD`, `dbsecret`). Short words (`pass`, `pwd`, `auth`) are
/// excluded — real words end with them (`surpass`, `oauth`).
const SUFFIX_CRED_WORDS: &[&str] = &["password", "passwd", "secret", "token", "credential", "apikey"];

/// Whitespace tokens with byte ranges (ASCII tokenization — command lines).
pub fn tokens_with_ranges(line: &str) -> Vec<(usize, &str)> {
    let bytes = line.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        out.push((start, &line[start..i]));
    }
    out
}

/// Shrink a captured value range so surrounding decoration is not part of
/// the masked span and is NOT counted in the reported length (triage round
/// 6, P2-A): leading quote/bracket decorations and trailing punctuation or
/// shell decoration (`ADMIN123=======…" | base64` masks as 8 chars, the
/// `=======` tail stays visible) are excluded. The trimmed characters stay
/// in the rendered line — only the value inside the span is replaced.
pub fn trim_value_edges(line: &str, start: usize, end: usize) -> (usize, usize) {
    /// Quote/bracket decorations that open a value — never part of it.
    const LEADING_PUNCT: &[char] = &['"', '\'', '(', '['];
    /// Line punctuation and shell decoration that may trail a value. `…`
    /// covers truncated fixtures; `)`/`]` pair the leading set.
    const TRAILING_PUNCT: &[char] = &[
        '=', '"', '\'', ';', ',', '|', '>', '<', '`', '\\', ')', ']', '…',
    ];
    if start >= end {
        return (start, end);
    }
    let sub = &line[start..end];
    let no_lead = sub.trim_start_matches(|c: char| LEADING_PUNCT.contains(&c));
    let trimmed = no_lead.trim_end_matches(|c: char| TRAILING_PUNCT.contains(&c));
    if trimmed.is_empty() {
        // All decoration — mask the raw span rather than emitting
        // `«0 chars masked»` (never claim an empty secret).
        return (start, end);
    }
    let new_start = start + (sub.len() - no_lead.len());
    (new_start, new_start + trimmed.len())
}

/// Normalize a candidate key: lowercase, strip edge decorations and quotes
/// (`"=======PASSWORD` → `password`, `?token` → `token`, `--api-token` →
/// `api-token`, `$'Host` → `host`, `"api_key"` → `api_key`).
fn normalize_key(raw: &str) -> String {
    raw.trim()
        .trim_matches(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .to_lowercase()
}

/// Word-boundary credential-key test (see module docs).
pub fn key_is_credential(raw: &str) -> bool {
    let key = normalize_key(raw);
    if key.is_empty() {
        return false;
    }
    if SAFE_KEYS.contains(&key.as_str())
        || sensitive_keys::NON_CREDENTIAL_KEYS.contains(&key.as_str())
    {
        return false;
    }
    if sensitive_keys::is_credential_key(&key) || CRED_KEYS.contains(&key.as_str()) {
        return true;
    }
    if key.split(['_', '-', '.']).any(|word| CRED_KEYS.contains(&word)) {
        return true;
    }
    SUFFIX_CRED_WORDS.iter().any(|w| key.ends_with(w))
}

/// Span of the value after the first credential separator inside one token.
/// `password=pass=word` hides everything after the FIRST `=`; query strings
/// stop at `&` (`?token=abc&x=1`); a quoted value that continues past
/// whitespace (`PGPASSWORD="two words"`) extends to the closing quote.
/// A flag-like value (`--key=no-bannner`) is NOT masked and is recorded in
/// `notes`. `None` when the key is not credential or the value is empty.
fn attached_kv_span(
    line: &str,
    tok: &str,
    start: usize,
    notes: &mut Vec<String>,
) -> Option<(usize, usize)> {
    for (pos, sep) in tok.char_indices() {
        if sep != '=' && sep != ':' {
            continue;
        }
        let key = &tok[..pos];
        // Query-string params: the credential name is the LAST path
        // segment (`https://host/reset?token=…` — the whole URL prefix is
        // not the key). Bare keys are unchanged by the rsplit.
        let param = key.rsplit(['/', '?', '&', ';', ',']).next().unwrap_or(key);
        if !key_is_credential(param) {
            continue;
        }
        if pos + 1 >= tok.len() {
            return None; // `PASSWORD:` — key visible, no value to mask
        }
        let rest = &tok[pos + 1..];
        // Cut at `&` ONLY inside a URL/query context: in config values and
        // .env files `&` is a legal password character, and the old
        // unconditional cut leaked the tail (`DB_PASSWORD=abc&def` printed
        // `&def` after the mask).
        let in_url_query =
            key.contains('?') || key.contains('&') || key.contains(';') || key.contains('/');
        let value_len = if in_url_query {
            rest.find('&').unwrap_or(rest.len())
        } else {
            rest.len()
        };
        if value_len == 0 {
            return None; // `?token=&x=1` — empty value
        }
        let vstart = start + pos + 1;
        let mut vend = vstart + value_len;
        let bytes = line.as_bytes();
        if matches!(bytes.get(vstart), Some(b'"') | Some(b'\'')) {
            let q = bytes[vstart];
            if let Some(close) = line[vstart + 1..].bytes().position(|c| c == q) {
                vend = vstart + 1 + close + 1;
            }
        }
        // The flag-word exemption only applies when the KEY itself is a
        // CLI flag (`--api-token=no-bannner`). For config keys (`password =
        // hunter-two`) the same shape is a passphrase-style password and
        // must be masked — the old unconditional exemption leaked it.
        let key_is_flag = key.starts_with('-');
        if key_is_flag && is_flag_like_value(&line[vstart..vend]) {
            let word = line[vstart..vend]
                .trim_matches(|c: char| c == '"' || c == '\'')
                .to_string();
            if !notes.iter().any(|n| n == &word) {
                notes.push(word);
            }
            return None; // value stays visible
        }
        return Some(trim_value_edges(line, vstart, vend));
    }
    None
}

/// Index of the value token following key token `i` — a standalone
/// `Bearer`/`bearer` scheme word is skipped (`Authorization: Bearer VALUE`
/// hides VALUE, not Bearer), and flags/URLs are not values.
fn value_token_after(toks: &[(usize, &str)], i: usize) -> Option<usize> {
    let j = i + 1;
    let (_, tok) = toks.get(j)?;
    if tok.eq_ignore_ascii_case("bearer") {
        return if j + 1 < toks.len() { Some(j + 1) } else { None };
    }
    let lower = tok.to_lowercase();
    if tok.starts_with('-') || lower.starts_with("http") {
        return None;
    }
    Some(j)
}

/// Span for value token `j`: a quoted single-token value keeps both quotes
/// visible and masks the interior (`"api_key": "«6 chars masked»"`); a
/// quoted value that continues past whitespace (`"two words"`) extends to
/// the closing quote and is masked raw; unquoted values trim quote edges.
fn span_for_value_token(line: &str, toks: &[(usize, &str)], j: usize) -> (usize, usize) {
    let (vstart, vtok) = toks[j];
    let bytes = line.as_bytes();
    if let Some(&q @ (b'"' | b'\'')) = bytes.get(vstart) {
        if let Some(close) = vtok[1..].bytes().position(|c| c == q) {
            if close + 2 == vtok.len() {
                return (vstart + 1, vstart + 1 + close);
            }
            return trim_value_edges(line, vstart, vstart + vtok.len());
        }
        // Opening quote not closed in this token — extend through the
        // following tokens until the closing quote (even if trailing
        // punctuation such as `,` or `;` follows the quote).
        let mut end = vstart + vtok.len();
        for k in (j + 1)..toks.len() {
            if let Some(close) = toks[k].1.bytes().position(|c| c == q) {
                end = toks[k].0 + close + 1;
                break;
            }
            end = toks[k].0 + toks[k].1.len();
        }
        return (vstart, end);
    }
    trim_value_edges(line, vstart, vstart + vtok.len())
}

/// Byte spans of every `user:pass` userinfo in `scheme://user:pass@host`
/// URLs on `line` — only when the userinfo contains a separator `:` (a bare
/// username is not credential material). Handles multiple URLs per line.
fn uri_credential_spans(line: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while let Some(rel) = line[offset..].find("://") {
        let scheme_end = offset + rel + 3;
        if scheme_end >= line.len() {
            break;
        }
        let rest = &line[scheme_end..];
        let token_end = rest
            .find(|c: char| c.is_ascii_whitespace() || matches!(c, '"' | '\''))
            .unwrap_or(rest.len());
        let url_part = &rest[..token_end];
        if let Some(at) = url_part.find('@') {
            let slash = url_part.find('/').unwrap_or(usize::MAX);
            let userinfo = &url_part[..at];
            if at < slash && !userinfo.is_empty() && userinfo.contains(':') {
                out.push((scheme_end, scheme_end + at));
            }
        }
        offset = scheme_end;
    }
    out
}

/// Structured spans only (no entropy scrub) — used by the history scanner's
/// filename filter, which must judge the SHAPE of the captured value, not a
/// scrubbed guess.
fn structured_spans(line: &str) -> Vec<(usize, usize)> {
    spans_impl(line, false).0
}

/// Collect EVERY byte range on the line that holds credential material.
/// Ordered by start, non-overlapping (merged). See the module docs for the
/// covered shapes and the matching contract.
pub fn secret_spans(line: &str) -> Vec<(usize, usize)> {
    spans_impl(line, true).0
}

/// A credential key's "value" that is actually a CLI flag word (`--force`,
/// `no-bannner`) — masking it would be noise (triage round 6, P3-C).
/// Lowercase-letters-and-dashes with no digits is the shape of flag words;
/// real tokens carry digits, uppercase or symbols (`7xSxRBgy`, `sk-hc-v1…`).
fn is_flag_like_value(tok: &str) -> bool {
    let t = tok.trim_matches(|c: char| c == '"' || c == '\'');
    t.starts_with('-')
        || (t.contains('-')
            && !t.chars().any(|c| c.is_ascii_digit())
            && t.chars().all(|c| c.is_ascii_lowercase() || c == '-'))
}

/// Mask one candidate value token — unless the KEY is a CLI flag and the
/// value is flag-like, in which case the value stays visible and a note is
/// recorded for the renderer (`low-entropy value, possibly not a secret`),
/// per the default-NOT-redact principle.
fn maybe_mask_value(
    line: &str,
    toks: &[(usize, &str)],
    j: usize,
    key_is_flag: bool,
    spans: &mut Vec<(usize, usize)>,
    notes: &mut Vec<String>,
) {
    let (_, vtok) = toks[j];
    if key_is_flag && is_flag_like_value(vtok) {
        let word = vtok.trim_matches(|c: char| c == '"' || c == '\'');
        if !notes.iter().any(|n| n == word) {
            notes.push(word.to_string());
        }
        return;
    }
    spans.push(span_for_value_token(line, toks, j));
}

fn spans_impl(line: &str, include_scrub: bool) -> (Vec<(usize, usize)>, Vec<String>) {
    let toks = tokens_with_ranges(line);
    let lower_line = line.to_lowercase();
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let mut notes: Vec<String> = Vec::new();

    for i in 0..toks.len() {
        let (start, tok) = toks[i];
        let lower = tok.to_lowercase();

        // A) separator attached inside the token: key=value, key:value,
        //    --key=value, ?token=..., 'password=admin'
        if let Some(span) = attached_kv_span(line, tok, start, &mut notes) {
            spans.push(span);
            continue;
        }

        // B) colon-terminated key token: `"api_key": VALUE`,
        //    `Authorization: Bearer VALUE`, `PASSWORD:`
        if lower.ends_with(':') && key_is_credential(&tok[..tok.len() - 1]) {
            if let Some(j) = value_token_after(&toks, i) {
                maybe_mask_value(line, &toks, j, tok.starts_with('-'), &mut spans, &mut notes);
            }
            continue;
        }

        // C) standalone separator token: `PASSWORD : ADMIN123`,
        //    `password = secret`
        if (tok == ":" || tok == "=") && i > 0 && key_is_credential(toks[i - 1].1) {
            if let Some(j) = value_token_after(&toks, i) {
                maybe_mask_value(
                    line,
                    &toks,
                    j,
                    toks[i - 1].1.starts_with('-'),
                    &mut spans,
                    &mut notes,
                );
            }
            continue;
        }

        // D) long flag with a credential name: --api-token VALUE
        if lower.starts_with("--") && lower.len() > 2 && key_is_credential(&lower[2..]) {
            if let Some(j) = value_token_after(&toks, i) {
                maybe_mask_value(line, &toks, j, true, &mut spans, &mut notes);
            }
            continue;
        }

        // E) bare scheme word: Bearer VALUE
        if lower == "bearer" {
            if let Some(j) = value_token_after(&toks, i) {
                maybe_mask_value(line, &toks, j, false, &mut spans, &mut notes);
            }
            continue;
        }

        // F) curl -u user:pass — the whole user:pass is masked
        if lower == "-u" {
            if let Some(&(vstart, vtok)) = toks.get(i + 1) {
                if vtok.contains(':') {
                    spans.push(trim_value_edges(line, vstart, vstart + vtok.len()));
                }
            }
            continue;
        }

        // G) attached client password: mysql -pSECRET / sshpass -pSECRET
        if lower.starts_with("-p") && lower.len() > 2 {
            let client = toks[..i].iter().rev().take(5).any(|(_, t)| {
                let p = t.to_lowercase();
                p.ends_with("mysql")
                    || p.ends_with("mysqldump")
                    || p.ends_with("mongo")
                    || p.ends_with("mongodump")
            });
            if client || lower.contains("pass") || lower_line.contains("sshpass") {
                spans.push(trim_value_edges(line, start + 2, start + tok.len()));
            }
            continue;
        }

        // H) bare `-p VALUE` (sshpass -p s3cret, docker login -p s3cret):
        //    masked unconditionally — a short low-entropy password would
        //    slip through the entropy scrub otherwise.
        if lower == "-p" {
            if let Some(&(vstart, vtok)) = toks.get(i + 1) {
                if !vtok.starts_with('-') && !vtok.to_lowercase().starts_with("http") {
                    spans.push(trim_value_edges(line, vstart, vstart + vtok.len()));
                }
            }
            continue;
        }
    }

    // I) URI userinfo fallback: `postgresql://user:pass@db.host/prod`
    spans.extend(uri_credential_spans(line));

    // J) explicit env assignment: `export DB_PASSWORD hunter2long` —
    //    space-separated, so the `export` prefix is required (a bare
    //    `password policy …` phrase stays readable).
    for i in 1..toks.len() {
        if toks[i - 1].1.eq_ignore_ascii_case("export")
            && !toks[i].1.contains('=')
            && key_is_credential(toks[i].1)
        {
            if let Some(&(vstart, vtok)) = toks.get(i + 1) {
                if !vtok.starts_with('-') && !vtok.to_lowercase().starts_with("http") {
                    spans.push(trim_value_edges(line, vstart, vstart + vtok.len()));
                } else if vtok.to_lowercase().starts_with("http") {
                    // URL after an export key — not a value.
                }
            }
        }
    }

    // K) final net: a long high-entropy token carrying a digit and no
    //    key/value/URL/flag shape. Tightened vs v0.2.3 — hostnames without
    //    digits (`zandero.my.id`), key/value tokens (`tokenizer=gpt2`),
    //    flags and URLs stay visible (the over-masking regression).
    if include_scrub {
        for (start, tok) in &toks {
            if tok.len() >= entropy::MIN_SECRET_LENGTH
                && tok.contains(|c: char| c.is_ascii_digit())
                && !tok.contains(':')
                && !tok.contains('=')
                && !tok.contains('/')
                && !tok.starts_with('-')
                && entropy::looks_like_secret(tok)
            {
                spans.push(trim_value_edges(line, *start, start + tok.len()));
            }
        }
    }

    // Merge overlapping spans, ordered by start.
    spans.sort_unstable();
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (s, e) in spans {
        match merged.last_mut() {
            Some(last) if s <= last.1 => last.1 = last.1.max(e),
            _ => merged.push((s, e)),
        }
    }
    (merged, notes)
}

/// First structured secret span — the value the history scanner judges for
/// the file-name false-positive filter. `None` when the line has no
/// structured credential shape (`cat credential.txt` stays `None`).
pub fn capture_candidate(line: &str) -> Option<(usize, usize)> {
    structured_spans(line).into_iter().next()
}

/// Mask EVERY captured credential span in place, then truncate to 120
/// chars. The values themselves are never printed — `«N chars masked»`
/// marks each hidden span's position, with the length counted AFTER edge
/// trimming (P2-A). Values judged flag-like are kept visible and annotated
/// (`low-entropy value, possibly not a secret: …` — P3-C).
pub fn mask_line(line: &str) -> String {
    let (spans, notes) = spans_impl(line, true);
    let mut out = String::with_capacity(line.len() + 24);
    let mut last = 0usize;
    for (start, end) in spans {
        out.push_str(&line[last..start]);
        out.push_str(&format!(
            "«{} chars masked»",
            line[start..end].chars().count()
        ));
        last = end;
    }
    out.push_str(&line[last.min(line.len())..]);
    if !notes.is_empty() {
        out.push_str(&format!(
            " (low-entropy value, possibly not a secret: {})",
            notes.join(", ")
        ));
    }

    let total = out.chars().count();
    let truncated: String = out.chars().take(120).collect();
    if total > 120 {
        format!("{truncated}…")
    } else {
        truncated
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Triage corpus — lines that MUST have their value redacted.
    /// (input, expected output) — exact equality.
    #[test]
    fn corpus_redaction_cases() {
        let cases = [
            // Spec table says «11 chars masked»; ADMIN123 is 8 chars and the
            // masker reports the true length — the contract is that the
            // value disappears while the key and separator stay visible.
            ("PASSWORD : ADMIN123", "PASSWORD : «8 chars masked»"),
            ("password=admin", "password=«5 chars masked»"),
            ("password = secret", "password = «6 chars masked»"),
            (
                "--api-token 7xSxRBgyNxOdFtCgGaAiqPw7bG9IUquR9jbgWS1Bn3c",
                "--api-token «43 chars masked»",
            ),
            ("Authorization: Bearer xxx", "Authorization: Bearer «3 chars masked»"),
            (
                "-H \"Authorization: Bearer sk-hc-v1-abc123\"",
                "-H \"Authorization: Bearer «15 chars masked»\"",
            ),
            ("?token=eyJhbGciOiJIUzI1NiJ9", "?token=«20 chars masked»"),
            ("\"api_key\": \"abc123\"", "\"api_key\": \"«6 chars masked»\""),
            ("client_secret = xyz", "client_secret = «3 chars masked»"),
            ("PASSWD : hunter2", "PASSWD : «7 chars masked»"),
        ];
        for (input, expected) in cases {
            assert_eq!(mask_line(input), expected, "input: {input:?}");
        }
    }

    /// Triage corpus — lines that must stay COMPLETELY visible.
    #[test]
    fn corpus_non_credential_cases_untouched() {
        let cases = [
            "-H $'Host: zandero.my.id'",
            "-H 'Content-Type: application/json'",
            "--data-urlencode 'action=csco_ajax_load_more'",
            "\"max_tokens\": 1024",
            "\"model\": \"gpt-4\"",
            "--user-agent Mozilla/5.0",
            "url=https://example.com/path",
            "username=jayy",
            "--url https://alumni.ch.tudelft.nl/",
            "tokenizer=gpt2",
        ];
        for input in cases {
            assert_eq!(mask_line(input), input, "over-masked: {input:?}");
        }
    }

    /// Triage corpus — edge cases.
    #[test]
    fn corpus_edge_cases() {
        assert_eq!(mask_line("password"), "password");
        assert_eq!(mask_line("token"), "token");
        assert_eq!(mask_line("PASSWORD:"), "PASSWORD:");
        assert_eq!(mask_line("password=pass=word"), "password=«9 chars masked»");
    }

    /// Triage round 6 (P2-A): trailing punctuation is NOT part of the
    /// value — the reported length matches the actual secret and the
    /// decoration stays visible after the mask.
    #[test]
    fn trailing_punctuation_is_not_masked() {
        assert_eq!(
            mask_line("PASSWORD : ADMIN123====================\" | base64"),
            "PASSWORD : «8 chars masked»====================\" | base64"
        );
        assert_eq!(
            mask_line("PASSWORD : ADMIN123===="),
            "PASSWORD : «8 chars masked»===="
        );
        // The P2-A field evidence shape: an 89-char over-mask becomes 5.
        let masked = mask_line("echo \"=======PASSWORD : ADMIN=======…\" | base64");
        assert!(!masked.contains("ADMIN"), "{masked}");
        assert!(masked.contains("«5 chars masked»=======…"), "{masked}");
        // Leading decorations are trimmed as well — quoted single-token
        // values keep their quotes visible (corpus contract).
        assert_eq!(mask_line("password = \"secret\""), "password = \"«6 chars masked»\"");
        // All-decoration value: never claim an empty secret.
        assert_eq!(mask_line("password=\"====\""), "password=«6 chars masked»");
    }

    /// Triage round 6 (P3-C): a flag word after a credential flag is NOT a
    /// secret — it stays visible and the renderer annotates it.
    #[test]
    fn low_entropy_flag_like_value_is_annotated_not_masked() {
        let masked = mask_line("wpscan --api-token no-bannner --force");
        assert!(masked.contains("no-bannner"), "value must stay visible: {masked}");
        assert!(
            masked.contains("low-entropy value, possibly not a secret: no-bannner"),
            "{masked}"
        );
        assert!(!masked.contains("chars masked»"), "nothing masked: {masked}");
        // Real tokens still mask — digits/uppercase are not flag-like.
        let masked = mask_line("--api-token 7xSxRBgy --force");
        assert!(!masked.contains("7xSxRBgy"), "{masked}");
        assert!(masked.contains("«8 chars masked»"), "{masked}");
        // Attached form reaches the same skip path.
        let masked = mask_line("wpscan --api-token=no-bannner --force");
        assert!(masked.contains("no-bannner"), "{masked}");
        assert!(masked.contains("low-entropy"), "{masked}");
        // Bearer values with digits still mask (N≈21 — fixture_03 contract).
        let masked = mask_line("Authorization: Bearer sk-hc-v1-abc123def456");
        assert!(!masked.contains("sk-hc-v1"), "{masked}");
        assert!(masked.contains("«21 chars masked»"), "{masked}");
    }

    /// v1.0.2 regressions: (a) passphrase-style values for config keys are
    /// masked even though they are lowercase-dash shaped; (b) `&` inside a
    /// non-URL value no longer truncates the mask; (c) URL query values
    /// still stop at `&`.
    #[test]
    fn passphrase_and_ampersand_values_are_masked() {
        let masked = mask_line("password = hunter-two");
        assert!(!masked.contains("hunter-two"), "leaked: {masked}");
        assert!(masked.contains("«10 chars masked»"), "{masked}");

        let masked = mask_line("db_password: my-super-secret-pass");
        assert!(!masked.contains("my-super-secret-pass"), "leaked: {masked}");

        let masked = mask_line("DB_PASSWORD=abc&def");
        assert!(masked.contains("«7 chars masked»"), "{masked}");
        assert!(!masked.contains("&def"), "leaked tail: {masked}");

        // Query context still cuts at `&` — only the param value masks.
        let masked = mask_line("https://host/?token=abc&x=1");
        assert!(masked.contains("«3 chars masked»&x=1"), "{masked}");

        // Passphrase as a key name is now recognized.
        let masked = mask_line("PASSPHRASE = hunter2long");
        assert!(!masked.contains("hunter2long"), "leaked: {masked}");
    }

    /// Query params glued inside a URL reach the same rule via the last
    /// path segment of the key.
    #[test]
    fn query_param_inside_url_is_masked() {
        let masked = mask_line("curl \"https://example.com/?token=eyJhbGc\"");
        assert!(!masked.contains("eyJhbGc"), "{masked}");
        assert!(masked.contains("?token=«7 chars masked»"), "{masked}");
        // Path/URL values without a credential param stay untouched.
        assert_eq!(
            mask_line("url=https://example.com/reset-password"),
            "url=https://example.com/reset-password"
        );
    }

    /// Key-matching precision: word boundaries, safe overrides, glued
    /// suffix forms.
    #[test]
    fn key_matching_is_word_boundary() {
        for key in [
            "password", "PASSWORD", "passwd", "pwd", "pass", "secret",
            "token", "api_key", "apikey", "api-token", "auth",
            "authorization", "bearer", "access_token", "refresh_token",
            "private_key", "client_secret", "credential", "db_password",
            "WPSCAN_API_TOKEN", "PGPASSWORD", "x-auth-token", "mytoken",
        ] {
            assert!(key_is_credential(key), "{key} must be credential");
        }
        for key in [
            "host", "Host", "content-type", "Content-Type", "action",
            "method", "mode", "type", "format", "max_tokens", "temperature",
            "model", "stream", "url", "path", "endpoint", "username",
            "num_chars", "length", "count", "tokenizer", "auth_type",
            "auth_method", "token_count", "password_length", "surpass",
            "oauth_type", "",
        ] {
            assert!(!key_is_credential(key), "{key:?} must NOT be credential");
        }
    }

    /// The P0-A evidence line from the field report: decoration characters
    /// around the key must not break detection, and `ADMIN` must vanish.
    #[test]
    fn field_evidence_decorated_password_colon_form() {
        let masked = mask_line("echo \"=======PASSWORD : ADMIN=======…\"");
        assert!(!masked.contains("ADMIN"), "leaked: {masked}");
        assert!(masked.contains("«"), "not masked: {masked}");
        let masked2 = mask_line("echo \"=======PASSWORD : ADMIN123=======…\"");
        assert!(!masked2.contains("ADMIN123"), "leaked: {masked2}");
    }

    /// v0.2.3 regression guards — shapes that must keep working.
    #[test]
    fn regression_guards_from_v023() {
        let masked = mask_line("export DB_PASSWORD hunter2longvalue99");
        assert!(!masked.contains("hunter2longvalue99"), "{masked}");

        let masked = mask_line("sshpass -p hunter2 ssh 10.0.0.5");
        assert!(!masked.contains("hunter2"), "{masked}");
        let attached = mask_line("sshpass -phunter2long ssh 10.0.0.5");
        assert!(!attached.contains("hunter2long"), "{attached}");

        let masked = mask_line("docker login -u admin -p Password123!");
        assert!(!masked.contains("Password123"), "{masked}");

        let masked = mask_line("PGPASSWORD=\"two words secret\" psql -h db");
        assert!(!masked.contains("two words"), "{masked}");
        assert!(!masked.contains("secret\""), "{masked}");

        let line = "curl -u admin:s3cret1 -H \"Authorization: Bearer tok1234567890abcdef\"";
        let masked = mask_line(line);
        assert!(!masked.contains("s3cret1"), "{masked}");
        assert!(!masked.contains("tok1234567890abcdef"), "{masked}");
        assert!(masked.matches("chars masked").count() >= 2, "{masked}");

        let masked = mask_line("echo \"secret a7Kp9Qz2Lm5VbX3N\"");
        assert!(!masked.contains("a7Kp9Qz2Lm5VbX3N"), "{masked}");

        // Context-only line: no secret material — must stay readable.
        assert_eq!(mask_line("password policy audit tools"), "password policy audit tools");
    }

    /// The wpscan/bearer evidence pair from v0.2.2 — exact counts kept.
    #[test]
    fn wpscan_and_bearer_evidence() {
        let token = "7xSxRBgyNxOdFtCgGaAiqPw7bG9IUquR9jbgWS1Bn3c";
        let line = format!("wpscan --url https://alumni.ch.tudelft.nl/ --api-token {token} --no-banner");
        let masked = mask_line(&line);
        assert!(!masked.contains("7xSxRBgy"), "leaked: {masked}");
        assert!(masked.contains("«43 chars masked»"), "{masked}");
        assert!(masked.contains("--api-token"));
        // The --url flag value is a URL — visible.
        assert!(masked.contains("https://alumni.ch.tudelft.nl/"), "{masked}");

        let bearer = "sk-hc-v1-ad3cdba9a30f439a84357d";
        let line = format!("curl -H \"Authorization: Bearer {bearer}\" https://ai.hackclub.com");
        let masked = mask_line(&line);
        assert!(!masked.contains("sk-hc-v1"), "leaked: {masked}");
        assert!(masked.contains("«31 chars masked»"), "{masked}");
        // Header name visible, token hidden:
        assert!(masked.contains("Authorization: Bearer"), "{masked}");
        // The URL argument stays visible.
        assert!(masked.contains("https://ai.hackclub.com"), "{masked}");

        // No candidate -> unchanged.
        assert_eq!(mask_line("cat credential.txt"), "cat credential.txt");
        let long = "x".repeat(200);
        assert_eq!(mask_line(&long).chars().count(), 121); // 120 + ellipsis
    }

    /// URI credentials and the multi-token quoted value extension.
    #[test]
    fn uri_and_quoted_value_shapes() {
        let masked = mask_line("psql postgresql://admin:hunter2secret@db.host/prod");
        assert!(!masked.contains("hunter2secret"), "{masked}");
        assert!(masked.contains("«19 chars masked»"), "{masked}");
        assert!(masked.contains("db.host/prod"), "{masked}");

        // JSON value quoted with a space inside — the whole value hides,
        // without swallowing subsequent JSON fields after a comma.
        let masked = mask_line("\"password\": \"two words\", \"model\": \"gpt-4\"");
        assert!(!masked.contains("two words"), "{masked}");
        assert!(masked.contains("\"model\": \"gpt-4\""), "over-masked: {masked}");

        // Second URL on the same line still masks its userinfo.
        let masked = mask_line(
            "curl https://public.example.com/ok && psql postgresql://admin:hunter2secret@db.host/prod",
        );
        assert!(!masked.contains("hunter2secret"), "leaked second URI: {masked}");
        assert!(masked.contains("https://public.example.com/ok"), "{masked}");
    }

    /// capture_candidate drives the filename FP filter: file names are
    /// captured, real values are not filename-shaped.
    #[test]
    fn capture_candidate_shapes() {
        let line = "--api-token 7xSxRBgyNxOdFtCgGaAiqPw7bG9IUquR9jbgWS1Bn3c";
        let (s, e) = capture_candidate(line).unwrap();
        assert_eq!(&line[s..e], "7xSxRBgyNxOdFtCgGaAiqPw7bG9IUquR9jbgWS1Bn3c");
        assert!(capture_candidate("cat credential.txt").is_none());
        assert!(capture_candidate("ls -la").is_none());
    }

    /// Spans are ordered and non-overlapping.
    #[test]
    fn spans_are_sorted_and_merged() {
        let spans = secret_spans("curl -u admin:s3cret1 -H \"Authorization: Bearer tok1234567890abcdef\"");
        for pair in spans.windows(2) {
            assert!(pair[0].0 < pair[1].0, "not sorted: {spans:?}");
            assert!(pair[0].1 <= pair[1].0, "overlapping: {spans:?}");
        }
    }
}

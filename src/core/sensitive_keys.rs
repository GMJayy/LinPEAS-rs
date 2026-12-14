//! Shared single source of truth for credential key classification across
//! both redaction (`core::redaction`) and secret detection (`modules::secrets`).

pub const NON_CREDENTIAL_KEYS: &[&str] = &[
    "max_tokens",
    "max-tokens",
    "num_tokens",
    "total_tokens",
    "prompt_tokens",
    "completion_tokens",
    "tokenizer",
    "token_type",
    "token_limit",
    "tokens_used",
    "context_window",
    "token_budget",
    "token_count",
    "token-count",
];

pub const CREDENTIAL_KEY_PATTERNS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "secret",
    "client_secret",
    "api_key",
    "api-key",
    "apikey",
    "api-token",
    "api_token",
    "access_token",
    "refresh_token",
    "private_key",
    "credential",
    "bearer",
    "authorization",
];

/// Returns `true` if `key` (variable name, header, JSON key, or CLI flag)
/// represents credential material that should be masked or reported.
pub fn is_credential_key(key: &str) -> bool {
    let k = key.to_lowercase();
    let k = k.trim_matches(|c: char| c == '"' || c == '\'' || c == ':' || c == '=' || c == '-');

    // Exclusion first — takes precedence over inclusion.
    if NON_CREDENTIAL_KEYS.iter().any(|e| k == *e) {
        return false;
    }

    // Exact match for short/ambiguous keys.
    if k == "token" || k == "auth" {
        return true;
    }

    // Pattern contains.
    CREDENTIAL_KEY_PATTERNS.iter().any(|p| k.contains(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn max_tokens_not_credential() {
        assert!(!is_credential_key("max_tokens"));
        assert!(!is_credential_key("num_tokens"));
        assert!(!is_credential_key("total_tokens"));
        assert!(!is_credential_key("tokenizer"));
        assert!(!is_credential_key("completion_tokens"));
    }

    #[test]
    fn api_token_is_credential() {
        assert!(is_credential_key("api-token"));
        assert!(is_credential_key("api_token"));
        assert!(is_credential_key("access_token"));
        assert!(is_credential_key("token"));
        assert!(is_credential_key("Bearer"));
        assert!(is_credential_key("password"));
    }
}

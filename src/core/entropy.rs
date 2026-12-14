//! Shannon-entropy gating for candidate secret values.
//!
//! Pattern matching alone ("password" appears on the line) flags every
//! placeholder and settings value. Combining the pattern with entropy on the
//! candidate *value* keeps the signal: `changeme` and `your_token_here` are
//! low-entropy and dropped, while random-looking tokens survive.

use std::collections::HashMap;

/// Entropy threshold in bits per character (from the FP-reduction spec).
pub const ENTROPY_THRESHOLD: f64 = 3.5;

/// Short strings cannot be reliably judged by entropy; require a minimum
/// length before trusting the measurement.
pub const MIN_SECRET_LENGTH: usize = 8;

/// Shannon entropy of `s` in bits per character (`0.0` for empty input).
pub fn shannon_entropy(s: &str) -> f64 {
    let len = s.chars().count();
    if len == 0 {
        return 0.0;
    }
    let mut freq: HashMap<char, usize> = HashMap::new();
    for c in s.chars() {
        *freq.entry(c).or_insert(0) += 1;
    }
    let len = len as f64;
    freq.values()
        .map(|count| {
            let p = *count as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// True when the value is long enough and high-entropy enough to be real
/// secret material rather than a placeholder (`changeme`, `your_token_here`).
pub fn looks_like_secret(value: &str) -> bool {
    let value = value.trim();
    value.chars().count() >= MIN_SECRET_LENGTH && shannon_entropy(value) > ENTROPY_THRESHOLD
}

/// True for dash-cased configuration identifiers (`scram-sha-256`,
/// `sha-512`, `argon2id-v19`) — settings *about* secrets, not secrets.
fn is_config_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 24
        && value.contains('-')
        && value
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-' | '/'))
}

/// Context-aware secret test for a config value under `key_lower`:
/// entropy path first, plus a narrow contextual rule that recovers common
/// real passwords (`Password123!`) that entropy alone under-rates, while
/// still rejecting placeholders and settings identifiers.
pub fn looks_like_secret_value(key_lower: &str, value: &str) -> bool {
    let value = value.trim();
    if value.chars().count() < MIN_SECRET_LENGTH || is_config_identifier(value) {
        return false;
    }
    looks_like_secret(value)
        || (key_lower.contains("password")
            && value.chars().any(|c| c.is_ascii_digit())
            && value.chars().any(|c| c.is_ascii_alphabetic()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_measurements() {
        assert_eq!(shannon_entropy(""), 0.0);
        assert!(shannon_entropy("aaaa") < 0.1);
        // 16 distinct characters -> exactly log2(16) = 4 bits.
        assert!((shannon_entropy("0f9e8d7c6b5a4321") - 4.0).abs() < 1e-9);
    }

    #[test]
    fn placeholders_are_rejected() {
        assert!(!looks_like_secret("changeme"));
        assert!(!looks_like_secret("your_token_here"));
        assert!(!looks_like_secret("example"));
        assert!(!looks_like_secret("P@ss")); // below MIN_SECRET_LENGTH
    }

    #[test]
    fn high_entropy_values_pass() {
        assert!(looks_like_secret("a7Kp9Qz2Lm5VbX3N"));
        assert!(looks_like_secret("0f9e8d7c6b5a4321")); // hex token = 4.0 bits
    }

    #[test]
    fn contextual_rule_balance() {
        // Real passwords with digits survive the entropy under-rating...
        assert!(looks_like_secret_value("password", "Password123!"));
        assert!(looks_like_secret_value("password", "SuperSecret123!"));
        // ...but settings identifiers never do.
        assert!(!looks_like_secret_value("password_encryption", "scram-sha-256"));
        assert!(!looks_like_secret_value("password_hash_algo", "argon2id-v19"));
        // Placeholders stay out.
        assert!(!looks_like_secret_value("password", "changeme"));
        assert!(!looks_like_secret_value("token", "your_token_here"));
        // Too short to judge.
        assert!(!looks_like_secret_value("password", "hunter2"));
        // Dash-delimited API keys, UUIDs, and mixed-case passphrases must survive.
        assert!(looks_like_secret_value(
            "api_key",
            "sk-ant-api03-xYz1234567890AbCdEf"
        ));
        assert!(looks_like_secret_value(
            "token",
            "f47ac10b-58cc-4372-a567-0e02b2c3d479"
        ));
        assert!(looks_like_secret_value("password", "My-Secret-Pass-2026"));
    }
}

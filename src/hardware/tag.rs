//! Tag recipients: age public keys that name their key type, not their maker.
//!
//! - `age1tag1…`: P-256.
//! - `age1tagpq1…`: post-quantum hybrid, ML-KEM-768 + P-256.
//!
//! Both `age-plugin-yubikey` (0.6.0+) and `age-plugin-se` (0.2.0+) make them,
//! so the prefix proves a hardware key but not which store holds it: only a
//! declared `store:` says that. Encrypting to one needs `age-plugin-tag` or
//! `age-plugin-tagpq` on `PATH`, which come with age.

/// Prefix of a P-256 tag recipient.
pub const CLASSIC_PREFIX: &str = "age1tag1";

/// Prefix of a post-quantum hybrid (ML-KEM-768 + P-256) tag recipient.
pub const POST_QUANTUM_PREFIX: &str = "age1tagpq1";

/// Whether `public_key` is a tag recipient of either type.
pub fn is_recipient(public_key: &str) -> bool {
    public_key.starts_with(CLASSIC_PREFIX) || is_post_quantum(public_key)
}

/// Whether `public_key` is a post-quantum tag recipient.
pub fn is_post_quantum(public_key: &str) -> bool {
    public_key.starts_with(POST_QUANTUM_PREFIX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_tag_prefixes_are_tag_recipients() {
        assert!(is_recipient("age1tag1qabc") && !is_post_quantum("age1tag1qabc"));
        assert!(is_recipient("age1tagpq1qabc") && is_post_quantum("age1tagpq1qabc"));
        for other in ["age1yubikey1qabc", "age1se1qabc", "age1pq1abc", "age1qabc"] {
            assert!(!is_recipient(other), "{other}");
        }
    }
}

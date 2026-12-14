//! Strict FQDN and IDN/Punycode domain validator.

use std::fmt;
use std::net::IpAddr;
use thiserror::Error;

const MAX_DOMAIN_LEN: usize = 253;
const MAX_LABEL_LEN: usize = 63;

const RESERVED_TLDS: &[&str] = &[
    "local",
    "localhost",
    "internal",
    "lan",
    "arpa",
    "home",
    "corp",
    "test",
    "invalid",
    "example",
    "localdomain",
];

/// Errors returned when validating an input domain name.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DomainError {
    #[error("domain name cannot be empty")]
    Empty,

    #[error("domain name must not include a URL scheme, path, query, or userinfo")]
    HasSchemeOrPath,

    #[error("domain name must not include a port")]
    HasPort,

    #[error("IP literals are not allowed; provide a domain name")]
    IpLiteralNotAllowed,

    #[error("invalid internationalized domain name (punycode)")]
    InvalidPunycode,

    #[error("domain name exceeds maximum length of 253 characters")]
    TooLong,

    #[error("invalid domain name syntax")]
    InvalidSyntax,

    #[error("reserved or internal TLD '.{0}' is not allowed")]
    ReservedTld(String),
}

/// A normalized, ASCII-punycode, validated FQDN.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ValidatedDomain(String);

impl ValidatedDomain {
    /// Returns the normalized domain string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consumes the wrapper and returns the inner `String`.
    pub fn into_inner(self) -> String {
        self.0
    }
}

impl fmt::Display for ValidatedDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for ValidatedDomain {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Validates and normalizes a domain name into an ASCII FQDN.
///
/// Rejects URLs, paths, ports, IP literals, internal/reserved TLDs, and malformed labels.
pub fn validate_domain(input: &str) -> Result<ValidatedDomain, DomainError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(DomainError::Empty);
    }

    if trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains('@')
        || trimmed.chars().any(char::is_whitespace)
    {
        return Err(DomainError::HasSchemeOrPath);
    }

    if trimmed.parse::<IpAddr>().is_ok() || (trimmed.starts_with('[') && trimmed.ends_with(']')) {
        return Err(DomainError::IpLiteralNotAllowed);
    }

    if trimmed.contains(':') {
        return Err(DomainError::HasPort);
    }

    // Allow a single trailing FQDN root dot, but reject leading/double dots.
    let without_root = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if without_root.is_empty() || without_root.starts_with('.') || without_root.ends_with('.') {
        return Err(DomainError::InvalidSyntax);
    }

    if without_root.is_ascii() && without_root.len() > MAX_DOMAIN_LEN {
        return Err(DomainError::TooLong);
    }

    let ascii = idna::domain_to_ascii_strict(without_root)
        .map_err(|_| {
            if without_root.is_ascii() && !without_root.to_ascii_lowercase().contains("xn--") {
                DomainError::InvalidSyntax
            } else {
                DomainError::InvalidPunycode
            }
        })?
        .to_ascii_lowercase();

    if ascii.len() > MAX_DOMAIN_LEN {
        return Err(DomainError::TooLong);
    }

    let labels: Vec<&str> = ascii.split('.').collect();
    if labels.len() < 2 {
        return Err(DomainError::InvalidSyntax);
    }

    for label in &labels {
        if label.is_empty() || label.len() > MAX_LABEL_LEN {
            return Err(DomainError::InvalidSyntax);
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(DomainError::InvalidSyntax);
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(DomainError::InvalidSyntax);
        }
    }

    let tld = labels[labels.len() - 1];
    if tld.len() < 2 || tld.bytes().all(|b| b.is_ascii_digit()) {
        return Err(DomainError::InvalidSyntax);
    }

    if RESERVED_TLDS.contains(&tld) {
        return Err(DomainError::ReservedTld(tld.to_owned()));
    }

    Ok(ValidatedDomain(ascii))
}

/// Returns the registrable organizational domain using the Mozilla Public Suffix List (RFC 7489 §3.2).
///
/// Examples:
/// - `news.ycombinator.com` -> `Some("ycombinator.com")`
/// - `shop.example.co.uk` -> `Some("example.co.uk")`
/// - `example.co.uk` -> `Some("example.co.uk")`
/// - `co.uk` -> `None`
pub fn organizational_domain(domain: &str) -> Option<String> {
    let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        return None;
    }
    let registrable = psl::domain(normalized.as_bytes())?;
    let org = std::str::from_utf8(registrable.as_bytes()).ok()?;
    Some(org.to_owned())
}

/// Returns strict ancestor domains climbing label-by-label up to and including the organizational domain.
///
/// Used for RFC 8659 §3 CAA tree climbing without ever querying a public suffix/TLD.
pub fn parent_domains_up_to_org(domain: &str) -> Vec<String> {
    let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let Some(org) = organizational_domain(&normalized) else {
        return Vec::new();
    };
    if normalized == org {
        return Vec::new();
    }

    let mut parents = Vec::new();
    let mut current = normalized.as_str();
    while let Some((_, rest)) = current.split_once('.') {
        parents.push(rest.to_owned());
        if rest == org {
            break;
        }
        current = rest;
    }
    parents
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_domains_and_normalizes() {
        assert_eq!(
            validate_domain("  Example.COM.  ").unwrap().as_str(),
            "example.com"
        );
        assert_eq!(
            validate_domain("sub.badtrip.software").unwrap().as_str(),
            "sub.badtrip.software"
        );
        assert_eq!(
            validate_domain("żółć.pl").unwrap().as_str(),
            "xn--kda4b0koi.pl"
        );
    }

    #[test]
    fn rejects_empty_and_schemes_and_paths() {
        assert_eq!(validate_domain("   "), Err(DomainError::Empty));
        assert_eq!(
            validate_domain("https://example.com"),
            Err(DomainError::HasSchemeOrPath)
        );
        assert_eq!(
            validate_domain("example.com/path"),
            Err(DomainError::HasSchemeOrPath)
        );
        assert_eq!(
            validate_domain("user@example.com"),
            Err(DomainError::HasSchemeOrPath)
        );
        assert_eq!(
            validate_domain("example.com?a=1"),
            Err(DomainError::HasSchemeOrPath)
        );
    }

    #[test]
    fn rejects_ports_and_ip_literals() {
        assert_eq!(
            validate_domain("example.com:443"),
            Err(DomainError::HasPort)
        );
        assert_eq!(
            validate_domain("127.0.0.1"),
            Err(DomainError::IpLiteralNotAllowed)
        );
        assert_eq!(
            validate_domain("8.8.8.8"),
            Err(DomainError::IpLiteralNotAllowed)
        );
        assert_eq!(
            validate_domain("::1"),
            Err(DomainError::IpLiteralNotAllowed)
        );
        assert_eq!(
            validate_domain("[::1]"),
            Err(DomainError::IpLiteralNotAllowed)
        );
    }

    #[test]
    fn rejects_reserved_tlds() {
        for tld in [
            "local",
            "localhost",
            "internal",
            "lan",
            "arpa",
            "home",
            "corp",
            "test",
            "invalid",
            "example",
            "localdomain",
        ] {
            let domain = format!("service.{tld}");
            assert_eq!(
                validate_domain(&domain),
                Err(DomainError::ReservedTld(tld.to_owned()))
            );
        }
    }

    #[test]
    fn rejects_invalid_syntax_and_lengths() {
        assert_eq!(
            validate_domain("localhost"),
            Err(DomainError::InvalidSyntax)
        );
        assert_eq!(
            validate_domain(".example.com"),
            Err(DomainError::InvalidSyntax)
        );
        assert_eq!(
            validate_domain("example.com.."),
            Err(DomainError::InvalidSyntax)
        );
        assert_eq!(validate_domain("-bad.com"), Err(DomainError::InvalidSyntax));
        assert_eq!(validate_domain("bad-.com"), Err(DomainError::InvalidSyntax));
        assert_eq!(validate_domain("123.456"), Err(DomainError::InvalidSyntax));
        assert_eq!(
            validate_domain("example.c"),
            Err(DomainError::InvalidSyntax)
        );

        let long_label = format!("{}.com", "a".repeat(64));
        assert_eq!(
            validate_domain(&long_label),
            Err(DomainError::InvalidSyntax)
        );

        let label62 = "a".repeat(62);
        let over_253 = format!("{label62}.{label62}.{label62}.{label62}.com");
        assert!(over_253.len() > 253);
        assert_eq!(validate_domain(&over_253), Err(DomainError::TooLong));
    }

    #[test]
    fn organizational_and_parent_domains_respect_public_suffix_list() {
        assert_eq!(
            organizational_domain("news.ycombinator.com").as_deref(),
            Some("ycombinator.com")
        );
        assert_eq!(
            organizational_domain("www.github.com").as_deref(),
            Some("github.com")
        );
        assert_eq!(
            organizational_domain("shop.example.co.uk").as_deref(),
            Some("example.co.uk")
        );
        assert_eq!(
            organizational_domain("example.co.uk").as_deref(),
            Some("example.co.uk")
        );
        assert_eq!(
            organizational_domain("sub.example.com.au").as_deref(),
            Some("example.com.au")
        );
        assert_eq!(organizational_domain("co.uk"), None);

        assert_eq!(
            parent_domains_up_to_org("a.b.example.co.uk"),
            vec!["b.example.co.uk".to_owned(), "example.co.uk".to_owned()]
        );
        assert_eq!(
            parent_domains_up_to_org("news.ycombinator.com"),
            vec!["ycombinator.com".to_owned()]
        );
        assert!(parent_domains_up_to_org("example.co.uk").is_empty());
        assert!(parent_domains_up_to_org("github.com").is_empty());
    }
}

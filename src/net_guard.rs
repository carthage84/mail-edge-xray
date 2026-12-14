//! SSRF and DNS-rebinding IP address guard.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use thiserror::Error;

/// Reason an IP address was rejected by the SSRF guard.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum IpRejectReason {
    #[error("DNS resolution returned no IP addresses")]
    EmptyResolution,

    #[error("unspecified IP address is not allowed")]
    Unspecified,

    #[error("private network IP address is not allowed")]
    Private,

    #[error("loopback IP address is not allowed")]
    Loopback,

    #[error("link-local / cloud metadata IP address is not allowed")]
    LinkLocal,

    #[error("shared CGNAT IP address (100.64.0.0/10) is not allowed")]
    SharedCgnat,

    #[error("documentation IP range is not allowed")]
    Documentation,

    #[error("benchmarking IP range is not allowed")]
    Benchmarking,

    #[error("multicast IP address is not allowed")]
    Multicast,

    #[error("reserved IP range is not allowed")]
    Reserved,

    #[error("IPv4-mapped IPv6 address (::ffff:0:0/96) is not allowed")]
    Ipv4Mapped,

    #[error("NAT64 well-known prefix (64:ff9b::/96) is not allowed")]
    Nat64WellKnown,

    #[error("IP address is explicitly blocked by server configuration")]
    ExplicitlyBlocked,
}

/// Classifies an IP address if it falls into any non-global, private, reserved,
/// or special-use range. Returns `None` if the IP is globally routable.
pub fn classify_non_global_ip(ip: IpAddr) -> Option<IpRejectReason> {
    match ip {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    }
}

/// Returns `true` only if the IP is a globally routable public IP address.
pub fn is_public_global_ip(ip: IpAddr) -> bool {
    classify_non_global_ip(ip).is_none()
}

/// Checks a single IP against non-global ranges and `blocked_ips` (respecting `self_allowlist`).
pub fn check_ip(
    ip: IpAddr,
    domain: &str,
    blocked_ips: &[IpAddr],
    self_allowlist: &[String],
) -> Result<(), IpRejectReason> {
    if let Some(reason) = classify_non_global_ip(ip) {
        return Err(reason);
    }

    if blocked_ips.contains(&ip) {
        let domain_lower = domain.trim_end_matches('.').to_ascii_lowercase();
        let allowed = self_allowlist.iter().any(|entry| {
            let allow_lower = entry.trim_end_matches('.').to_ascii_lowercase();
            domain_lower == allow_lower || domain_lower.ends_with(&format!(".{allow_lower}"))
        });
        if !allowed {
            return Err(IpRejectReason::ExplicitlyBlocked);
        }
    }

    Ok(())
}

/// Validates that a resolved IP list is non-empty and that EVERY address is permitted.
pub fn validate_resolved_ips(
    ips: &[IpAddr],
    domain: &str,
    blocked_ips: &[IpAddr],
    self_allowlist: &[String],
) -> Result<Vec<IpAddr>, IpRejectReason> {
    if ips.is_empty() {
        return Err(IpRejectReason::EmptyResolution);
    }

    for &ip in ips {
        check_ip(ip, domain, blocked_ips, self_allowlist)?;
    }

    Ok(ips.to_vec())
}

fn classify_v4(ip: Ipv4Addr) -> Option<IpRejectReason> {
    let [a, b, c, _d] = ip.octets();

    // 0.0.0.0/8 ("This network")
    if a == 0 {
        return Some(IpRejectReason::Unspecified);
    }
    // 10.0.0.0/8 (RFC 1918)
    if a == 10 {
        return Some(IpRejectReason::Private);
    }
    // 100.64.0.0/10 (RFC 6598 CGNAT)
    if a == 100 && (64..=127).contains(&b) {
        return Some(IpRejectReason::SharedCgnat);
    }
    // 127.0.0.0/8 (Loopback)
    if a == 127 {
        return Some(IpRejectReason::Loopback);
    }
    // 169.254.0.0/16 (Link-local & cloud metadata)
    if a == 169 && b == 254 {
        return Some(IpRejectReason::LinkLocal);
    }
    // 172.16.0.0/12 (RFC 1918)
    if a == 172 && (16..=31).contains(&b) {
        return Some(IpRejectReason::Private);
    }
    // 192.0.0.0/24 (IETF protocol assignments)
    if a == 192 && b == 0 && c == 0 {
        return Some(IpRejectReason::Reserved);
    }
    // 192.0.2.0/24 (TEST-NET-1)
    if a == 192 && b == 0 && c == 2 {
        return Some(IpRejectReason::Documentation);
    }
    // 192.88.99.0/24 (Deprecated 6to4 relay anycast)
    if a == 192 && b == 88 && c == 99 {
        return Some(IpRejectReason::Reserved);
    }
    // 192.168.0.0/16 (RFC 1918)
    if a == 192 && b == 168 {
        return Some(IpRejectReason::Private);
    }
    // 198.18.0.0/15 (Benchmarking)
    if a == 198 && (18..=19).contains(&b) {
        return Some(IpRejectReason::Benchmarking);
    }
    // 198.51.100.0/24 (TEST-NET-2)
    if a == 198 && b == 51 && c == 100 {
        return Some(IpRejectReason::Documentation);
    }
    // 203.0.113.0/24 (TEST-NET-3)
    if a == 203 && b == 0 && c == 113 {
        return Some(IpRejectReason::Documentation);
    }
    // 224.0.0.0/4 (Multicast)
    if (224..=239).contains(&a) {
        return Some(IpRejectReason::Multicast);
    }
    // 240.0.0.0/4 (Reserved / Broadcast 255.255.255.255)
    if a >= 240 {
        return Some(IpRejectReason::Reserved);
    }

    None
}

fn classify_v6(ip: Ipv6Addr) -> Option<IpRejectReason> {
    if ip.is_unspecified() {
        return Some(IpRejectReason::Unspecified);
    }
    if ip.is_loopback() {
        return Some(IpRejectReason::Loopback);
    }
    // ::ffff:0:0/96 (IPv4-mapped IPv6 addresses are always rejected)
    if ip.to_ipv4_mapped().is_some() {
        return Some(IpRejectReason::Ipv4Mapped);
    }

    let segs = ip.segments();

    // 64:ff9b::/96 (NAT64 well-known prefix)
    if segs[0] == 0x0064
        && segs[1] == 0xff9b
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0
    {
        return Some(IpRejectReason::Nat64WellKnown);
    }
    // 100::/64 (Discard-only)
    if segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 {
        return Some(IpRejectReason::Reserved);
    }
    // 2001::/32 (Teredo tunneling, RFC 4380)
    if segs[0] == 0x2001 && segs[1] == 0x0000 {
        return Some(IpRejectReason::Reserved);
    }
    // 2001:db8::/32 (Documentation)
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return Some(IpRejectReason::Documentation);
    }
    // 2002::/16 (6to4 tunneling, RFC 3056)
    if segs[0] == 0x2002 {
        return Some(IpRejectReason::Reserved);
    }
    // fc00::/7 (Unique local address)
    if (segs[0] & 0xfe00) == 0xfc00 {
        return Some(IpRejectReason::Private);
    }
    // fe80::/10 (Link-local unicast)
    if (segs[0] & 0xffc0) == 0xfe80 {
        return Some(IpRejectReason::LinkLocal);
    }
    // fec0::/10 (Deprecated site-local, RFC 3879)
    if (segs[0] & 0xffc0) == 0xfec0 {
        return Some(IpRejectReason::Private);
    }
    // ff00::/8 (Multicast)
    if (segs[0] & 0xff00) == 0xff00 {
        return Some(IpRejectReason::Multicast);
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("valid test IP")
    }

    #[test]
    fn allows_public_ipv4_and_ipv6() {
        assert!(is_public_global_ip(ip("1.1.1.1")));
        assert!(is_public_global_ip(ip("8.8.8.8")));
        assert!(is_public_global_ip(ip("100.63.255.255")));
        assert!(is_public_global_ip(ip("100.128.0.0")));
        assert!(is_public_global_ip(ip("172.15.255.255")));
        assert!(is_public_global_ip(ip("172.32.0.0")));
        assert!(is_public_global_ip(ip("2606:4700:4700::1111")));
    }

    #[test]
    fn rejects_all_non_global_ipv4_ranges() {
        let cases = [
            ("0.0.0.0", IpRejectReason::Unspecified),
            ("0.1.2.3", IpRejectReason::Unspecified),
            ("10.0.0.1", IpRejectReason::Private),
            ("100.64.0.1", IpRejectReason::SharedCgnat),
            ("100.127.255.254", IpRejectReason::SharedCgnat),
            ("127.0.0.1", IpRejectReason::Loopback),
            ("169.254.169.254", IpRejectReason::LinkLocal),
            ("172.16.0.1", IpRejectReason::Private),
            ("172.31.255.255", IpRejectReason::Private),
            ("192.0.0.1", IpRejectReason::Reserved),
            ("192.0.2.1", IpRejectReason::Documentation),
            ("192.88.99.1", IpRejectReason::Reserved),
            ("192.168.1.1", IpRejectReason::Private),
            ("198.18.0.1", IpRejectReason::Benchmarking),
            ("198.19.255.254", IpRejectReason::Benchmarking),
            ("198.51.100.1", IpRejectReason::Documentation),
            ("203.0.113.1", IpRejectReason::Documentation),
            ("224.0.0.1", IpRejectReason::Multicast),
            ("240.0.0.1", IpRejectReason::Reserved),
            ("255.255.255.255", IpRejectReason::Reserved),
        ];

        for (addr, expected) in cases {
            assert_eq!(classify_non_global_ip(ip(addr)), Some(expected), "{addr}");
            assert!(!is_public_global_ip(ip(addr)), "{addr}");
        }
    }

    #[test]
    fn rejects_non_global_and_v4_mapped_ipv6() {
        let cases = [
            ("::", IpRejectReason::Unspecified),
            ("::1", IpRejectReason::Loopback),
            ("::ffff:127.0.0.1", IpRejectReason::Ipv4Mapped),
            ("::ffff:169.254.169.254", IpRejectReason::Ipv4Mapped),
            ("::ffff:8.8.8.8", IpRejectReason::Ipv4Mapped),
            ("64:ff9b::1.1.1.1", IpRejectReason::Nat64WellKnown),
            ("100::1", IpRejectReason::Reserved),
            ("2001::1", IpRejectReason::Reserved),
            ("2001:db8::1", IpRejectReason::Documentation),
            ("2002:c0a8:0101::1", IpRejectReason::Reserved),
            ("fc00::1", IpRejectReason::Private),
            ("fd12:3456::1", IpRejectReason::Private),
            ("fe80::1", IpRejectReason::LinkLocal),
            ("fec0::1", IpRejectReason::Private),
            ("ff02::1", IpRejectReason::Multicast),
        ];

        for (addr, expected) in cases {
            assert_eq!(classify_non_global_ip(ip(addr)), Some(expected), "{addr}");
        }
        assert!(is_public_global_ip(ip("2001:4860:4860::8888")));
    }

    #[test]
    fn blocked_ips_respects_self_allowlist() {
        let blocked = vec![ip("93.184.216.34")];
        let allowlist = vec!["badtrip.software".to_owned()];

        assert_eq!(
            check_ip(ip("93.184.216.34"), "evil.com", &blocked, &allowlist),
            Err(IpRejectReason::ExplicitlyBlocked)
        );
        assert_eq!(
            check_ip(
                ip("93.184.216.34"),
                "BadTrip.Software",
                &blocked,
                &allowlist
            ),
            Ok(())
        );
        assert_eq!(
            check_ip(
                ip("93.184.216.34"),
                "www.badtrip.software",
                &blocked,
                &allowlist
            ),
            Ok(())
        );
        assert_eq!(
            check_ip(
                ip("93.184.216.34"),
                "notbadtrip.software",
                &blocked,
                &allowlist
            ),
            Err(IpRejectReason::ExplicitlyBlocked)
        );
    }

    #[test]
    fn validate_resolved_ips_rejects_empty_and_mixed_slices() {
        let blocked = vec![];
        let allowlist = vec![];

        assert_eq!(
            validate_resolved_ips(&[], "example.com", &blocked, &allowlist),
            Err(IpRejectReason::EmptyResolution)
        );

        let mixed = [ip("1.1.1.1"), ip("169.254.169.254")];
        assert_eq!(
            validate_resolved_ips(&mixed, "example.com", &blocked, &allowlist),
            Err(IpRejectReason::LinkLocal)
        );

        let all_public = [ip("1.1.1.1"), ip("2606:4700:4700::1111")];
        assert_eq!(
            validate_resolved_ips(&all_public, "example.com", &blocked, &allowlist),
            Ok(all_public.to_vec())
        );
    }
}

//! Pure HTTP security headers, redirect chain, caching, and Cloudflare origin-leak auditor.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::model::{
    CacheInfo, HeaderCheck, HttpReport, Issue, RedirectHop, SecurityHeaders, ServerHeaders,
    Severity, SpfReport, TlsInfo,
};
use crate::net_guard::is_public_global_ip;

const MIN_HSTS_MAX_AGE_SECS: u64 = 15_552_000; // 180 days

/// Signals extracted from the root SPF record for passive origin-IP leak detection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpfOriginSignals {
    pub bare_ipv4s: Vec<Ipv4Addr>,
    pub has_a_mechanism: bool,
}

/// Raw HTTP + TLS snapshot collected by the probe before auditing.
#[derive(Debug, Clone, Default)]
pub struct RawHttpSnapshot {
    pub domain: String,
    pub redirect_chain: Vec<RedirectHop>,
    pub www_status: Option<u16>,
    pub tls: Option<TlsInfo>,
    pub final_headers: Vec<(String, String)>,
    pub probe_errors: Vec<Issue>,
    pub spf_signals: SpfOriginSignals,
    pub resolved_domain_ips: Vec<IpAddr>,
}

/// Extracts bare public IPv4s (single hosts or `/30..=/32`) and `a` mechanisms from root SPF.
pub fn extract_root_spf_signals(spf: &SpfReport) -> SpfOriginSignals {
    let mut signals = SpfOriginSignals::default();
    let Some(tree) = &spf.tree else {
        return signals;
    };

    for mech in &tree.mechanisms {
        if mech.unreachable {
            continue;
        }
        if mech.mech_type == "a" {
            signals.has_a_mechanism = true;
            continue;
        }
        if mech.mech_type == "ip4" {
            let trimmed = mech.raw.trim_start_matches(['+', '-', '~', '?']);
            if let Some(val) = trimmed
                .get(4..)
                .filter(|_| trimmed.len() >= 4 && trimmed[..4].eq_ignore_ascii_case("ip4:"))
            {
                let (ip_str, prefix_len) = match val.split_once('/') {
                    Some((ip_part, p_part)) => (ip_part, p_part.parse::<u8>().ok()),
                    None => (val, Some(32)),
                };
                if let Some(prefix) = prefix_len
                    && prefix >= 30
                    && let Ok(v4) = ip_str.parse::<Ipv4Addr>()
                    && is_public_global_ip(IpAddr::V4(v4))
                {
                    signals.bare_ipv4s.push(v4);
                }
            }
        }
    }

    signals
}

/// Returns `true` if `ip` belongs to Cloudflare's published anycast IPv4 or IPv6 ranges.
pub fn is_cloudflare_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            const CF_V4: &[(&str, u8)] = &[
                ("173.245.48.0", 20),
                ("103.21.244.0", 22),
                ("103.22.200.0", 22),
                ("103.31.4.0", 22),
                ("141.101.64.0", 18),
                ("108.162.192.0", 18),
                ("190.93.240.0", 20),
                ("188.114.96.0", 20),
                ("197.234.240.0", 22),
                ("198.41.128.0", 17),
                ("162.158.0.0", 15),
                ("104.16.0.0", 13),
                ("104.24.0.0", 14),
                ("172.64.0.0", 13),
                ("131.0.72.0", 22),
            ];
            let addr = u32::from(v4);
            CF_V4.iter().any(|(net_str, prefix)| {
                let net: Ipv4Addr = net_str.parse().expect("valid Cloudflare IPv4 CIDR");
                let mask = if *prefix == 0 {
                    0
                } else {
                    !0u32 << (32 - prefix)
                };
                (addr & mask) == (u32::from(net) & mask)
            })
        }
        IpAddr::V6(v6) => {
            const CF_V6: &[(&str, u8)] = &[
                ("2400:cb00::", 32),
                ("2606:4700::", 32),
                ("2803:f800::", 32),
                ("2405:b500::", 32),
                ("2405:8100::", 32),
                ("2a06:98c0::", 29),
                ("2c0f:f248::", 32),
            ];
            let addr = u128::from(v6);
            CF_V6.iter().any(|(net_str, prefix)| {
                let net: Ipv6Addr = net_str.parse().expect("valid Cloudflare IPv6 CIDR");
                let mask = if *prefix == 0 {
                    0
                } else {
                    !0u128 << (128 - prefix)
                };
                (addr & mask) == (u128::from(net) & mask)
            })
        }
    }
}

/// Audits a `RawHttpSnapshot` into an `HttpReport` with zero-false-positive rules.
pub fn audit_http(snapshot: &RawHttpSnapshot) -> HttpReport {
    let mut issues = snapshot.probe_errors.clone();

    audit_redirect_chain(&snapshot.redirect_chain, &mut issues);

    let mut tls = snapshot.tls.clone();
    if let Some(ref mut tls_info) = tls {
        if let Some(alt_svc) = first_header(&snapshot.final_headers, "alt-svc")
            && alt_svc.to_ascii_lowercase().contains("h3=")
        {
            tls_info.protocol = match tls_info.protocol.take() {
                Some(existing) if !existing.eq_ignore_ascii_case("h3") => {
                    Some(format!("h3 (alt-svc) / {existing}"))
                }
                _ => Some("h3".to_owned()),
            };
        }
        audit_tls(tls_info, &mut issues);
    }

    let server_val = first_header(&snapshot.final_headers, "server").map(str::to_owned);
    let x_powered_by = first_header(&snapshot.final_headers, "x-powered-by").map(str::to_owned);

    if let Some(ref srv) = server_val
        && has_version_number(srv)
    {
        issues.push(Issue {
            code: "SERVER_VERSION_LEAK".to_owned(),
            severity: Severity::Warn,
            message: format!(
                "Server header exposes software version ('{srv}'); suppress version tokens."
            ),
        });
    }
    if let Some(ref powered) = x_powered_by {
        issues.push(Issue {
            code: "X_POWERED_BY_LEAK".to_owned(),
            severity: Severity::Warn,
            message: format!(
                "X-Powered-By header exposes stack ('{powered}'); remove it at the edge/backend."
            ),
        });
    }

    let is_shopify = is_shopify_platform(&snapshot.final_headers, &snapshot.resolved_domain_ips);
    let has_http_response = !snapshot.final_headers.is_empty();
    let security_headers = audit_security_headers(
        &snapshot.final_headers,
        has_http_response,
        is_shopify,
        &mut issues,
    );

    let cache_control = first_header(&snapshot.final_headers, "cache-control").map(str::to_owned);
    let cf_cache_status =
        first_header(&snapshot.final_headers, "cf-cache-status").map(str::to_owned);
    let is_cloudflare = first_header(&snapshot.final_headers, "cf-ray").is_some()
        || server_val
            .as_deref()
            .is_some_and(|s| s.to_ascii_lowercase().contains("cloudflare"));
    let detected_cdn = if is_shopify {
        Some(
            if is_cloudflare {
                "Shopify (Cloudflare)"
            } else {
                "Shopify"
            }
            .to_owned(),
        )
    } else {
        detect_cdn(&snapshot.final_headers)
    };
    let x_cache = [
        "x-cache",
        "x-vercel-cache",
        "x-nextjs-cache",
        "x-proxy-cache",
    ]
    .into_iter()
    .find_map(|name| first_header(&snapshot.final_headers, name).map(str::to_owned));
    let sets_cookie_on_home = snapshot
        .final_headers
        .iter()
        .any(|(name, _)| name == "set-cookie");

    if is_cloudflare
        && cf_cache_status
            .as_deref()
            .is_some_and(|s| s.eq_ignore_ascii_case("dynamic"))
        && sets_cookie_on_home
    {
        issues.push(if is_shopify {
            Issue {
                code: "CF_COOKIE_BYPASSES_CACHE".to_owned(),
                severity: Severity::Info,
                message: "Cloudflare cf-cache-status is DYNAMIC with storefront cookies (managed by Shopify edge platform).".to_owned(),
            }
        } else {
            Issue {
                code: "CF_COOKIE_BYPASSES_CACHE".to_owned(),
                severity: Severity::Warn,
                message: "Cloudflare cf-cache-status is DYNAMIC while home page sets Set-Cookie; session/locale cookies may bypass edge cache.".to_owned(),
            }
        });
    }

    if let Some(ref cc) = cache_control
        && cc.to_ascii_lowercase().contains("no-store")
    {
        issues.push(Issue {
            code: "HOME_CACHE_NO_STORE".to_owned(),
            severity: Severity::Warn,
            message: "Home page responds with Cache-Control: no-store; every visitor hits the origin backend.".to_owned(),
        });
    }

    let is_https_response = tls.is_some()
        || snapshot
            .redirect_chain
            .last()
            .is_some_and(|h| h.url.starts_with("https://"));
    if is_https_response && sets_cookie_on_home {
        audit_cookies(&snapshot.final_headers, is_shopify, &mut issues);
    }

    audit_www_apex_consistency(snapshot, &mut issues);

    let origin_leak_warning = if is_cloudflare {
        detect_origin_leak(
            &snapshot.spf_signals,
            &snapshot.resolved_domain_ips,
            &mut issues,
        )
    } else {
        None
    };

    HttpReport {
        redirect_chain: snapshot.redirect_chain.clone(),
        www_status: snapshot.www_status,
        tls,
        server_headers: ServerHeaders {
            server: server_val,
            x_powered_by,
        },
        security_headers,
        cache: CacheInfo {
            cache_control,
            cf_cache_status,
            detected_cdn,
            x_cache,
            sets_cookie_on_home,
        },
        origin_leak_warning,
        issues,
    }
}

fn audit_redirect_chain(chain: &[RedirectHop], issues: &mut Vec<Issue>) {
    let Some(first) = chain.first() else {
        return;
    };

    if first.url.starts_with("http://") {
        if (200..300).contains(&first.status) {
            issues.push(Issue {
                code: "NO_HTTPS_REDIRECT".to_owned(),
                severity: Severity::Error,
                message: format!(
                    "Plain HTTP '{}' returned {} without redirecting to HTTPS.",
                    first.url, first.status
                ),
            });
        } else if first.status == 302 || first.status == 307 {
            issues.push(Issue {
                code: "TEMPORARY_HTTPS_REDIRECT".to_owned(),
                severity: Severity::Warn,
                message: format!(
                    "HTTP->HTTPS redirect uses temporary {} instead of 301/308.",
                    first.status
                ),
            });
        }
    }

    let redirect_hops = chain
        .iter()
        .filter(|h| (300..400).contains(&h.status))
        .count();
    if redirect_hops >= 2 {
        issues.push(Issue {
            code: "DOUBLE_REDIRECT_HOP".to_owned(),
            severity: Severity::Warn,
            message: format!(
                "Redirect chain takes {redirect_hops} redirect hops; consolidate to a single 301/308 hop."
            ),
        });
    }
}

fn audit_tls(tls: &TlsInfo, issues: &mut Vec<Issue>) {
    let is_expired = tls.days_remaining.is_some_and(|d| d <= 0);

    if !tls.san_matches {
        issues.push(Issue {
            code: "TLS_SAN_MISMATCH".to_owned(),
            severity: Severity::Error,
            message: "TLS certificate SAN does not match the target hostname.".to_owned(),
        });
    }

    if let Some(days) = tls.days_remaining {
        if days <= 0 {
            issues.push(Issue {
                code: "TLS_EXPIRED".to_owned(),
                severity: Severity::Error,
                message: format!("TLS certificate expired ({days} days remaining)."),
            });
        } else if days <= 14 {
            issues.push(Issue {
                code: "TLS_EXPIRING_SOON".to_owned(),
                severity: Severity::Warn,
                message: format!("TLS certificate expires in {days} days."),
            });
        }
    }

    if !tls.valid && tls.san_matches && !is_expired {
        let detail = tls
            .verify_error
            .as_deref()
            .map(|e| format!(" ({e})"))
            .unwrap_or_default();
        issues.push(Issue {
            code: "TLS_INVALID".to_owned(),
            severity: Severity::Error,
            message: format!("TLS certificate chain failed verification{detail}."),
        });
    }

    if let Some(ver) = tls.tls_version.as_deref() {
        if ver == "TLSv1.0" || ver == "TLSv1.1" {
            issues.push(Issue {
                code: "TLS_LEGACY_VERSION".to_owned(),
                severity: Severity::Warn,
                message: format!(
                    "Server negotiated deprecated {ver}; disable TLS 1.0/1.1 and enable TLS 1.2/1.3."
                ),
            });
        } else if ver == "TLSv1.2" {
            issues.push(Issue {
                code: "TLS_NOT_1_3".to_owned(),
                severity: Severity::Info,
                message: "Server negotiated TLSv1.2; enabling TLSv1.3 is recommended for faster handshakes and modern ciphers.".to_owned(),
            });
        }
    }
}

/// Returns `true` if `ip` belongs to Shopify's published edge anycast range (`23.227.38.0/24`).
pub fn is_shopify_ip(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v4) if v4.octets()[0] == 23 && v4.octets()[1] == 227 && v4.octets()[2] == 38)
}

/// Returns `true` when response headers or resolved edge IPs identify a Shopify storefront.
pub fn is_shopify_platform(headers: &[(String, String)], resolved_ips: &[IpAddr]) -> bool {
    first_header(headers, "x-shopid").is_some()
        || first_header(headers, "x-shopify-stage").is_some()
        || first_header(headers, "powered-by")
            .is_some_and(|v| v.to_ascii_lowercase().contains("shopify"))
        || first_header(headers, "x-powered-by")
            .is_some_and(|v| v.to_ascii_lowercase().contains("shopify"))
        || first_header(headers, "server")
            .is_some_and(|v| v.to_ascii_lowercase().contains("shopify"))
        || headers
            .iter()
            .any(|(k, v)| k == "set-cookie" && v.to_ascii_lowercase().contains("_shopify_"))
        || resolved_ips.iter().any(|&ip| is_shopify_ip(ip))
}

/// Identifies common CDN / edge proxy providers from response headers.
pub fn detect_cdn(headers: &[(String, String)]) -> Option<String> {
    let server = first_header(headers, "server")
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let via = first_header(headers, "via")
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    let is_cf = first_header(headers, "cf-ray").is_some() || server.contains("cloudflare");
    let is_shop = is_shopify_platform(headers, &[]);

    if is_shop {
        return Some(
            if is_cf {
                "Shopify (Cloudflare)"
            } else {
                "Shopify"
            }
            .to_owned(),
        );
    }
    if is_cf {
        return Some("Cloudflare".to_owned());
    }
    if first_header(headers, "x-vercel-id").is_some() || server.contains("vercel") {
        return Some("Vercel".to_owned());
    }
    if first_header(headers, "x-amz-cf-id").is_some()
        || first_header(headers, "x-amz-cf-pop").is_some()
        || via.contains("cloudfront")
    {
        return Some("Amazon CloudFront".to_owned());
    }
    if first_header(headers, "x-fastly-request-id").is_some()
        || (first_header(headers, "x-served-by")
            .is_some_and(|v| v.to_ascii_lowercase().starts_with("cache-"))
            && via.contains("varnish"))
    {
        return Some("Fastly".to_owned());
    }
    if first_header(headers, "x-nf-request-id").is_some() || server.contains("netlify") {
        return Some("Netlify".to_owned());
    }
    if server.contains("bunnycdn") || first_header(headers, "cdn-pullzone").is_some() {
        return Some("BunnyCDN".to_owned());
    }
    if first_header(headers, "x-akamai-transformed").is_some()
        || first_header(headers, "akamai-grn").is_some()
    {
        return Some("Akamai".to_owned());
    }
    if first_header(headers, "x-azure-ref").is_some() {
        return Some("Azure Front Door".to_owned());
    }
    if first_header(headers, "x-cache").is_some() || via.contains("varnish") {
        return Some("Varnish".to_owned());
    }

    None
}

fn audit_cookies(headers: &[(String, String)], is_shopify: bool, issues: &mut Vec<Issue>) {
    let mut missing_secure = Vec::new();
    let mut missing_httponly = Vec::new();
    let mut missing_samesite = Vec::new();

    for (name, val) in headers {
        if name != "set-cookie" {
            continue;
        }
        let mut parts = val.split(';');
        let cookie_pair = parts.next().unwrap_or("").trim();
        let cookie_name = cookie_pair
            .split_once('=')
            .map(|(k, _)| k.trim())
            .filter(|k| !k.is_empty())
            .unwrap_or("cookie")
            .to_owned();

        let attrs: Vec<String> = parts.map(|p| p.trim().to_ascii_lowercase()).collect();
        if !attrs.iter().any(|a| a == "secure") {
            missing_secure.push(cookie_name.clone());
        }
        if !attrs.iter().any(|a| a == "httponly") {
            missing_httponly.push(cookie_name.clone());
        }
        if !attrs.iter().any(|a| a.starts_with("samesite=")) {
            missing_samesite.push(cookie_name);
        }
    }

    if !missing_secure.is_empty() {
        issues.push(if is_shopify {
            Issue {
                code: "COOKIE_MISSING_SECURE".to_owned(),
                severity: Severity::Info,
                message: format!(
                    "Set-Cookie over HTTPS is missing the Secure attribute ({}) — managed by Shopify platform.",
                    missing_secure.join(", ")
                ),
            }
        } else {
            Issue {
                code: "COOKIE_MISSING_SECURE".to_owned(),
                severity: Severity::Warn,
                message: format!(
                    "Set-Cookie over HTTPS is missing the Secure attribute ({}).",
                    missing_secure.join(", ")
                ),
            }
        });
    }
    if !missing_httponly.is_empty() {
        issues.push(Issue {
            code: "COOKIE_MISSING_HTTPONLY".to_owned(),
            severity: Severity::Info,
            message: format!(
                "Set-Cookie is missing HttpOnly ({}); verify whether JS access is intentional.",
                missing_httponly.join(", ")
            ),
        });
    }
    if !missing_samesite.is_empty() {
        issues.push(Issue {
            code: "COOKIE_MISSING_SAMESITE".to_owned(),
            severity: Severity::Info,
            message: format!(
                "Set-Cookie is missing an explicit SameSite attribute ({}).",
                missing_samesite.join(", ")
            ),
        });
    }
}

fn audit_www_apex_consistency(snapshot: &RawHttpSnapshot, issues: &mut Vec<Issue>) {
    if snapshot.domain.starts_with("www.") || snapshot.www_status != Some(200) {
        return;
    }

    let expected_apex_https = format!("https://{}/", snapshot.domain);
    let apex_served_200 = snapshot
        .redirect_chain
        .last()
        .is_some_and(|hop| hop.status == 200 && hop.url.eq_ignore_ascii_case(&expected_apex_https));

    if apex_served_200 {
        issues.push(Issue {
            code: "DUPLICATE_WWW_APEX".to_owned(),
            severity: Severity::Warn,
            message: "Both apex and www returned HTTP 200 without a canonical 301/308 redirect — risk of duplicate content and split edge cache.".to_owned(),
        });
    }
}

fn audit_security_headers(
    headers: &[(String, String)],
    has_http_response: bool,
    is_shopify: bool,
    issues: &mut Vec<Issue>,
) -> SecurityHeaders {
    let hsts_val = first_header(headers, "strict-transport-security").map(str::to_owned);
    let nosniff_val = first_header(headers, "x-content-type-options").map(str::to_owned);
    let xfo_val = first_header(headers, "x-frame-options").map(str::to_owned);
    let valid_xfo = xfo_val.as_deref().is_some_and(is_valid_xfo);
    let valid_csp_frame_ancestors = headers
        .iter()
        .filter(|(k, _)| k == "content-security-policy")
        .map(|(_, v)| v.as_str())
        .any(has_effective_csp_frame_ancestors);
    let referrer_val = first_header(headers, "referrer-policy")
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned);
    let referrer_is_weak = referrer_val.as_deref().is_some_and(is_weak_referrer_policy);
    let permissions_val = first_header(headers, "permissions-policy")
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned);

    let frame_present = valid_xfo || valid_csp_frame_ancestors;
    let frame_value = if valid_xfo {
        xfo_val.clone()
    } else if valid_csp_frame_ancestors {
        Some("CSP frame-ancestors".to_owned())
    } else {
        xfo_val.clone()
    };

    if has_http_response {
        match &hsts_val {
            None => issues.push(Issue {
                code: "MISSING_HSTS".to_owned(),
                severity: Severity::Warn,
                message: "Missing Strict-Transport-Security (HSTS) header.".to_owned(),
            }),
            Some(v) => match parse_hsts_max_age(v) {
                Some(age) if age >= MIN_HSTS_MAX_AGE_SECS => {}
                _ => issues.push(if is_shopify {
                    Issue {
                        code: "WEAK_HSTS_MAX_AGE".to_owned(),
                        severity: Severity::Info,
                        message: "HSTS max-age is below 180 days (managed by Shopify platform defaults; cannot be overridden by store owners).".to_owned(),
                    }
                } else {
                    Issue {
                        code: "WEAK_HSTS_MAX_AGE".to_owned(),
                        severity: Severity::Warn,
                        message: format!("HSTS max-age should be at least {MIN_HSTS_MAX_AGE_SECS} seconds (180 days)."),
                    }
                }),
            },
        }

        match &nosniff_val {
            Some(v) if v.trim().eq_ignore_ascii_case("nosniff") => {}
            _ => issues.push(Issue {
                code: "MISSING_NOSNIFF".to_owned(),
                severity: Severity::Warn,
                message: "Missing 'X-Content-Type-Options: nosniff' header.".to_owned(),
            }),
        }

        if !frame_present {
            issues.push(Issue {
                code: "MISSING_FRAME_PROTECTION".to_owned(),
                severity: Severity::Warn,
                message: "Missing effective clickjacking protection (set X-Frame-Options: DENY/SAMEORIGIN or a restrictive CSP frame-ancestors directive).".to_owned(),
            });
        }

        match &referrer_val {
            None => issues.push(Issue {
                code: "MISSING_REFERRER_POLICY".to_owned(),
                severity: Severity::Warn,
                message: "Missing Referrer-Policy header.".to_owned(),
            }),
            Some(v) if referrer_is_weak => issues.push(Issue {
                code: "WEAK_REFERRER_POLICY".to_owned(),
                severity: Severity::Warn,
                message: format!(
                    "Referrer-Policy '{v}' leaks full URLs across origins; prefer 'strict-origin-when-cross-origin'."
                ),
            }),
            Some(_) => {}
        }

        if permissions_val.is_none() {
            issues.push(Issue {
                code: "MISSING_PERMISSIONS_POLICY".to_owned(),
                severity: Severity::Warn,
                message: "Missing Permissions-Policy header.".to_owned(),
            });
        }
    }

    SecurityHeaders {
        hsts: HeaderCheck {
            present: hsts_val.is_some(),
            value: hsts_val,
        },
        nosniff: HeaderCheck {
            present: nosniff_val.is_some(),
            value: nosniff_val,
        },
        frame_protection: HeaderCheck {
            present: frame_present,
            value: frame_value,
        },
        referrer_policy: HeaderCheck {
            present: referrer_val.is_some() && !referrer_is_weak,
            value: referrer_val,
        },
        permissions_policy: HeaderCheck {
            present: permissions_val.is_some(),
            value: permissions_val,
        },
    }
}

fn is_valid_xfo(val: &str) -> bool {
    let trimmed = val.trim();
    trimmed.eq_ignore_ascii_case("deny") || trimmed.eq_ignore_ascii_case("sameorigin")
}

fn has_effective_csp_frame_ancestors(csp: &str) -> bool {
    for directive in csp.split(';') {
        let mut tokens = directive.split_whitespace();
        let Some(name) = tokens.next() else {
            continue;
        };
        if !name.eq_ignore_ascii_case("frame-ancestors") {
            continue;
        }
        let values: Vec<&str> = tokens.collect();
        if values.is_empty() {
            return false;
        }
        let is_wildcard = values.iter().any(|tok| {
            *tok == "*" || tok.eq_ignore_ascii_case("http:") || tok.eq_ignore_ascii_case("https:")
        });
        if !is_wildcard {
            return true;
        }
    }
    false
}

fn is_weak_referrer_policy(val: &str) -> bool {
    val.split(',')
        .map(str::trim)
        .rfind(|s| !s.is_empty())
        .is_some_and(|effective| effective.eq_ignore_ascii_case("unsafe-url"))
}

fn detect_origin_leak(
    spf: &SpfOriginSignals,
    resolved_domain_ips: &[IpAddr],
    issues: &mut Vec<Issue>,
) -> Option<String> {
    let mut leaked_ips: Vec<String> = Vec::new();

    for &v4 in &spf.bare_ipv4s {
        let ip = IpAddr::V4(v4);
        if !is_cloudflare_ip(ip) && !is_shopify_ip(ip) {
            leaked_ips.push(v4.to_string());
        }
    }

    if spf.has_a_mechanism {
        for &ip in resolved_domain_ips {
            if is_public_global_ip(ip) && !is_cloudflare_ip(ip) && !is_shopify_ip(ip) {
                let s = ip.to_string();
                if !leaked_ips.contains(&s) {
                    leaked_ips.push(s);
                }
            }
        }
    }

    if leaked_ips.is_empty() {
        return None;
    }

    let msg = format!(
        "Non-Cloudflare IP(s) found in SPF ({}) — these may be dedicated mail servers, or if any host your web origin, restrict ports 80/443 to Cloudflare IPs.",
        leaked_ips.join(", ")
    );
    issues.push(Issue {
        code: "ORIGIN_IP_LEAK_RISK".to_owned(),
        severity: Severity::Warn,
        message: msg.clone(),
    });
    Some(msg)
}

fn first_header<'a>(headers: &'a [(String, String)], key: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, val)| val.as_str())
}

fn has_version_number(server: &str) -> bool {
    let bytes = server.as_bytes();
    bytes
        .windows(2)
        .any(|w| w[0] == b'/' && w[1].is_ascii_digit())
}

fn parse_hsts_max_age(value: &str) -> Option<u64> {
    for part in value.split(';') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim().eq_ignore_ascii_case("max-age")
        {
            return v.trim().trim_matches('"').parse::<u64>().ok();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{SpfMechanism, SpfNode};

    fn base_headers() -> Vec<(String, String)> {
        vec![
            ("server".to_owned(), "nginx".to_owned()),
            (
                "strict-transport-security".to_owned(),
                "max-age=31536000".to_owned(),
            ),
            ("x-content-type-options".to_owned(), "nosniff".to_owned()),
            (
                "content-security-policy".to_owned(),
                "default-src 'self'; frame-ancestors 'none'".to_owned(),
            ),
            (
                "referrer-policy".to_owned(),
                "strict-origin-when-cross-origin".to_owned(),
            ),
            ("permissions-policy".to_owned(), "camera=()".to_owned()),
        ]
    }

    #[test]
    fn clean_modern_headers_zero_false_positives() {
        // Note: no X-Frame-Options (CSP frame-ancestors is used), no includeSubDomains on HSTS, bare Server: nginx
        let snapshot = RawHttpSnapshot {
            domain: "badtrip.software".to_owned(),
            redirect_chain: vec![
                RedirectHop {
                    url: "http://badtrip.software/".to_owned(),
                    status: 301,
                    location: Some("https://badtrip.software/".to_owned()),
                },
                RedirectHop {
                    url: "https://badtrip.software/".to_owned(),
                    status: 200,
                    location: None,
                },
            ],
            www_status: Some(301),
            tls: Some(TlsInfo {
                valid: true,
                days_remaining: Some(80),
                issuer: Some("Let's Encrypt".to_owned()),
                san_matches: true,
                protocol: Some("h2".to_owned()),
                tls_version: Some("TLSv1.3".to_owned()),
                verify_error: None,
            }),
            final_headers: base_headers(),
            ..Default::default()
        };

        let report = audit_http(&snapshot);
        assert!(report.issues.is_empty(), "unexpected: {:?}", report.issues);
        assert!(report.security_headers.frame_protection.present);
        assert_eq!(
            report.security_headers.frame_protection.value.as_deref(),
            Some("CSP frame-ancestors")
        );
    }

    #[test]
    fn detects_redirect_tls_version_leak_and_cache_issues() {
        let mut headers = vec![
            ("server".to_owned(), "cloudflare".to_owned()),
            ("cf-ray".to_owned(), "12345-WAW".to_owned()),
            ("cf-cache-status".to_owned(), "DYNAMIC".to_owned()),
            ("set-cookie".to_owned(), "session=abc; Path=/".to_owned()),
            ("cache-control".to_owned(), "no-store, private".to_owned()),
            ("x-powered-by".to_owned(), "PHP/7.4.33".to_owned()),
            ("alt-svc".to_owned(), "h3=\":443\"; ma=86400".to_owned()),
        ];
        headers.push((
            "strict-transport-security".to_owned(),
            "max-age=300".to_owned(),
        ));

        let snapshot = RawHttpSnapshot {
            domain: "example.com".to_owned(),
            redirect_chain: vec![
                RedirectHop {
                    url: "http://example.com/".to_owned(),
                    status: 302,
                    location: Some("http://www.example.com/".to_owned()),
                },
                RedirectHop {
                    url: "http://www.example.com/".to_owned(),
                    status: 301,
                    location: Some("https://www.example.com/".to_owned()),
                },
            ],
            www_status: Some(200),
            tls: Some(TlsInfo {
                valid: true,
                days_remaining: Some(7),
                issuer: Some("ZeroSSL".to_owned()),
                san_matches: true,
                protocol: Some("h2".to_owned()),
                tls_version: Some("TLSv1.3".to_owned()),
                verify_error: None,
            }),
            final_headers: headers,
            ..Default::default()
        };

        let report = audit_http(&snapshot);
        let codes: Vec<&str> = report.issues.iter().map(|i| i.code.as_str()).collect();
        for expected in [
            "TEMPORARY_HTTPS_REDIRECT",
            "DOUBLE_REDIRECT_HOP",
            "TLS_EXPIRING_SOON",
            "X_POWERED_BY_LEAK",
            "WEAK_HSTS_MAX_AGE",
            "MISSING_NOSNIFF",
            "MISSING_FRAME_PROTECTION",
            "MISSING_REFERRER_POLICY",
            "MISSING_PERMISSIONS_POLICY",
            "CF_COOKIE_BYPASSES_CACHE",
            "HOME_CACHE_NO_STORE",
        ] {
            assert!(codes.contains(&expected), "missing {expected} in {codes:?}");
        }
        assert_eq!(
            report.tls.as_ref().unwrap().protocol.as_deref(),
            Some("h3 (alt-svc) / h2")
        );
    }

    #[test]
    fn cloudflare_origin_ip_leak_and_cf_ip_exclusion() {
        let spf = SpfReport {
            records_found: 1,
            raw: None,
            total_lookups: 0,
            void_lookups: 0,
            all_qualifier: Some("-all".to_owned()),
            tree: Some(SpfNode {
                domain: "example.com".to_owned(),
                raw: None,
                mechanisms: vec![
                    SpfMechanism {
                        raw: "ip4:104.16.1.1".to_owned(),
                        mech_type: "ip4".to_owned(),
                        cost: 0,
                        unreachable: false,
                    },
                    SpfMechanism {
                        raw: "ip4:203.0.113.55".to_owned(),
                        mech_type: "ip4".to_owned(),
                        cost: 0,
                        unreachable: false,
                    },
                ],
                children: vec![],
                lookup_cost: 0,
                issues: vec![],
            }),
            issues: vec![],
        };

        // 203.0.113.55 is TEST-NET-3 (filtered by is_public_global_ip), so use a real public non-CF IP like 198.51.100? No, use 8.8.4.4 for test
        let mut spf_public = spf;
        spf_public.tree.as_mut().unwrap().mechanisms[1].raw = "ip4:8.8.4.4".to_owned();

        let signals = extract_root_spf_signals(&spf_public);
        assert_eq!(signals.bare_ipv4s.len(), 2);

        let snapshot = RawHttpSnapshot {
            domain: "example.com".to_owned(),
            final_headers: vec![("server".to_owned(), "cloudflare".to_owned())],
            spf_signals: signals,
            ..Default::default()
        };

        let report = audit_http(&snapshot);
        assert!(
            report
                .origin_leak_warning
                .as_deref()
                .is_some_and(|w| w.contains("8.8.4.4") && !w.contains("104.16.1.1"))
        );
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.code == "ORIGIN_IP_LEAK_RISK")
        );
    }

    #[test]
    fn detects_universal_cdn_providers() {
        assert_eq!(
            detect_cdn(&[("cf-ray".into(), "123".into())]).as_deref(),
            Some("Cloudflare")
        );
        assert_eq!(
            detect_cdn(&[("x-vercel-id".into(), "fra1::abc".into())]).as_deref(),
            Some("Vercel")
        );
        assert_eq!(
            detect_cdn(&[("x-amz-cf-id".into(), "xyz".into())]).as_deref(),
            Some("Amazon CloudFront")
        );
        assert_eq!(
            detect_cdn(&[("x-fastly-request-id".into(), "123".into())]).as_deref(),
            Some("Fastly")
        );
        assert_eq!(
            detect_cdn(&[("x-nf-request-id".into(), "123".into())]).as_deref(),
            Some("Netlify")
        );
        assert_eq!(
            detect_cdn(&[("server".into(), "BunnyCDN-DE1".into())]).as_deref(),
            Some("BunnyCDN")
        );
        assert_eq!(
            detect_cdn(&[("akamai-grn".into(), "0.abc".into())]).as_deref(),
            Some("Akamai")
        );
        assert_eq!(
            detect_cdn(&[("x-cache".into(), "HIT".into())]).as_deref(),
            Some("Varnish")
        );
    }

    #[test]
    fn audits_cookie_security_flags_on_https() {
        let secure_snapshot = RawHttpSnapshot {
            domain: "example.com".to_owned(),
            redirect_chain: vec![RedirectHop {
                url: "https://example.com/".to_owned(),
                status: 200,
                location: None,
            }],
            final_headers: vec![(
                "set-cookie".to_owned(),
                "sid=1; Path=/; Secure; HttpOnly; SameSite=Lax".to_owned(),
            )],
            ..Default::default()
        };
        let secure_report = audit_http(&secure_snapshot);
        assert!(
            !secure_report
                .issues
                .iter()
                .any(|i| i.code.starts_with("COOKIE_MISSING_"))
        );

        let insecure_snapshot = RawHttpSnapshot {
            domain: "example.com".to_owned(),
            redirect_chain: vec![RedirectHop {
                url: "https://example.com/".to_owned(),
                status: 200,
                location: None,
            }],
            final_headers: vec![("set-cookie".to_owned(), "PHPSESSID=abc; Path=/".to_owned())],
            ..Default::default()
        };
        let insecure_report = audit_http(&insecure_snapshot);
        let codes: Vec<&str> = insecure_report
            .issues
            .iter()
            .map(|i| i.code.as_str())
            .collect();
        assert!(codes.contains(&"COOKIE_MISSING_SECURE"));
        assert!(codes.contains(&"COOKIE_MISSING_HTTPONLY"));
        assert!(codes.contains(&"COOKIE_MISSING_SAMESITE"));
    }

    #[test]
    fn detects_duplicate_www_apex_and_tls_versions() {
        let dup_snapshot = RawHttpSnapshot {
            domain: "example.com".to_owned(),
            redirect_chain: vec![RedirectHop {
                url: "https://example.com/".to_owned(),
                status: 200,
                location: None,
            }],
            www_status: Some(200),
            tls: Some(TlsInfo {
                valid: true,
                days_remaining: Some(60),
                issuer: Some("Let's Encrypt".to_owned()),
                san_matches: true,
                protocol: Some("h2".to_owned()),
                tls_version: Some("TLSv1.2".to_owned()),
                verify_error: None,
            }),
            ..Default::default()
        };
        let report = audit_http(&dup_snapshot);
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.code == "DUPLICATE_WWW_APEX" && i.severity == Severity::Warn)
        );
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.code == "TLS_NOT_1_3" && i.severity == Severity::Info)
        );
    }

    #[test]
    fn shopify_anycast_ip_is_excluded_from_origin_leak() {
        let snapshot = RawHttpSnapshot {
            domain: "earache.com".to_owned(),
            final_headers: vec![
                ("server".to_owned(), "cloudflare".to_owned()),
                ("cf-ray".to_owned(), "abc-LHR".to_owned()),
                ("x-shopid".to_owned(), "123456".to_owned()),
            ],
            spf_signals: SpfOriginSignals {
                bare_ipv4s: vec![Ipv4Addr::new(23, 227, 38, 65)],
                has_a_mechanism: true,
            },
            resolved_domain_ips: vec![IpAddr::V4(Ipv4Addr::new(23, 227, 38, 65))],
            ..Default::default()
        };

        let report = audit_http(&snapshot);
        assert!(report.origin_leak_warning.is_none());
        assert!(
            !report
                .issues
                .iter()
                .any(|i| i.code == "ORIGIN_IP_LEAK_RISK")
        );
        assert_eq!(
            report.cache.detected_cdn.as_deref(),
            Some("Shopify (Cloudflare)")
        );
    }

    #[test]
    fn shopify_platform_downgrades_managed_hsts_cache_and_cookies_to_info() {
        let mut headers = base_headers();
        headers.retain(|(k, _)| k != "strict-transport-security");
        headers.push(("server".to_owned(), "cloudflare".to_owned()));
        headers.push(("cf-ray".to_owned(), "12345-WAW".to_owned()));
        headers.push(("cf-cache-status".to_owned(), "DYNAMIC".to_owned()));
        headers.push(("x-shopid".to_owned(), "99999".to_owned()));
        headers.push((
            "strict-transport-security".to_owned(),
            "max-age=7889238".to_owned(),
        ));
        headers.push((
            "set-cookie".to_owned(),
            "localization=US; Path=/; HttpOnly".to_owned(),
        ));

        let snapshot = RawHttpSnapshot {
            domain: "shop.test".to_owned(),
            redirect_chain: vec![RedirectHop {
                url: "https://shop.test/".to_owned(),
                status: 200,
                location: None,
            }],
            final_headers: headers,
            ..Default::default()
        };

        let report = audit_http(&snapshot);
        for code in [
            "WEAK_HSTS_MAX_AGE",
            "CF_COOKIE_BYPASSES_CACHE",
            "COOKIE_MISSING_SECURE",
        ] {
            let issue = report
                .issues
                .iter()
                .find(|i| i.code == code)
                .unwrap_or_else(|| panic!("expected {code} in {:?}", report.issues));
            assert_eq!(issue.severity, Severity::Info, "{code} should be Info");
            assert!(
                issue.message.contains("Shopify"),
                "{code} should mention Shopify: {}",
                issue.message
            );
        }
    }

    #[test]
    fn rejects_weak_clickjacking_referrer_and_empty_permissions_headers() {
        let snapshot = RawHttpSnapshot {
            domain: "weak.test".to_owned(),
            final_headers: vec![
                (
                    "strict-transport-security".to_owned(),
                    "max-age=31536000".to_owned(),
                ),
                ("x-content-type-options".to_owned(), "nosniff".to_owned()),
                ("x-frame-options".to_owned(), "ALLOWALL".to_owned()),
                (
                    "content-security-policy".to_owned(),
                    "frame-ancestors *".to_owned(),
                ),
                ("referrer-policy".to_owned(), "unsafe-url".to_owned()),
                ("permissions-policy".to_owned(), "   ".to_owned()),
            ],
            tls: Some(TlsInfo {
                valid: false,
                days_remaining: Some(-3),
                issuer: Some("Self-Signed".to_owned()),
                san_matches: true,
                protocol: Some("h2".to_owned()),
                tls_version: Some("TLSv1.3".to_owned()),
                verify_error: Some("certificate expired".to_owned()),
            }),
            ..Default::default()
        };

        let report = audit_http(&snapshot);
        assert!(!report.security_headers.frame_protection.present);
        assert!(!report.security_headers.referrer_policy.present);
        assert!(!report.security_headers.permissions_policy.present);

        let codes: Vec<&str> = report.issues.iter().map(|i| i.code.as_str()).collect();
        for expected in [
            "MISSING_FRAME_PROTECTION",
            "WEAK_REFERRER_POLICY",
            "MISSING_PERMISSIONS_POLICY",
            "TLS_EXPIRED",
        ] {
            assert!(codes.contains(&expected), "missing {expected} in {codes:?}");
        }
    }
}

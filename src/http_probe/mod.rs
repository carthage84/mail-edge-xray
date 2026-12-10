//! SSRF-safe HTTP redirect walker, header-only prober, and TLS/edge auditor.

pub mod audit;
pub mod tls;

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use reqwest::StatusCode;
use reqwest::redirect::Policy;
use url::Url;

use crate::config::AppConfig;
use crate::dns::DnsLookup;
use crate::domain::{ValidatedDomain, validate_domain};
use crate::http_probe::audit::{RawHttpSnapshot, audit_http, extract_root_spf_signals};
use crate::model::{HttpReport, Issue, RedirectHop, Severity, SpfReport};
use crate::net_guard::validate_resolved_ips;

/// Maximum number of HTTP redirects followed per walk.
pub const MAX_REDIRECT_HOPS: usize = 5;
/// User-Agent sent on passive HTTP probes.
pub const USER_AGENT: &str = "mail-edge-xray/0.1 (+https://github.com/carthage84/mail-edge-xray)";

/// Validates a hop URL (or relative `Location` joined against `base`) for SSRF safety.
///
/// Only `http://` (port 80) and `https://` (port 443) with valid public FQDNs and no userinfo are allowed.
pub fn validate_hop_url(
    raw_url: &str,
    base: Option<&Url>,
) -> Result<(Url, ValidatedDomain, u16), String> {
    let parsed = match base {
        Some(b) => b
            .join(raw_url)
            .map_err(|e| format!("invalid redirect URL '{raw_url}': {e}"))?,
        None => Url::parse(raw_url).map_err(|e| format!("invalid URL '{raw_url}': {e}"))?,
    };

    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(format!("disallowed URL scheme '{scheme}'"));
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("URL userinfo is not allowed".to_owned());
    }

    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| "missing port".to_owned())?;
    let expected_port = if scheme == "http" { 80 } else { 443 };
    if port != expected_port {
        return Err(format!(
            "disallowed port {port} for scheme '{scheme}' (only {expected_port} allowed)"
        ));
    }

    let host = parsed
        .host_str()
        .ok_or_else(|| "URL has no host".to_owned())?;
    let validated_host =
        validate_domain(host).map_err(|e| format!("invalid host '{host}': {e}"))?;

    Ok((parsed, validated_host, port))
}

async fn resolve_and_pin_ip<D: DnsLookup + ?Sized>(
    dns: &D,
    domain: &str,
    config: &AppConfig,
) -> Result<(IpAddr, Vec<IpAddr>), String> {
    let raw_ips = dns
        .ips(domain)
        .await
        .map_err(|e| format!("DNS resolution failed for '{domain}': {e}"))?;
    let valid_ips = validate_resolved_ips(
        &raw_ips,
        domain,
        &config.blocked_ips,
        &config.self_allowlist,
    )
    .map_err(|reason| format!("SSRF guard blocked '{domain}': {reason}"))?;

    // Prefer IPv4 when available for widest host compatibility.
    let pinned = valid_ips
        .iter()
        .copied()
        .find(|ip| ip.is_ipv4())
        .unwrap_or(valid_ips[0]);

    Ok((pinned, valid_ips))
}

async fn send_header_only_request(
    url: &Url,
    host: &str,
    pinned_ip: IpAddr,
    port: u16,
    config: &AppConfig,
) -> Result<(u16, Vec<(String, String)>), String> {
    let client = reqwest::Client::builder()
        .redirect(Policy::none())
        .resolve(host, SocketAddr::new(pinned_ip, port))
        .connect_timeout(Duration::from_secs(config.connect_timeout_secs))
        .timeout(Duration::from_secs(config.request_timeout_secs))
        .user_agent(USER_AGENT)
        .build()
        .map_err(|e| format!("failed to build HTTP client: {e}"))?;

    let mut resp = client
        .head(url.clone())
        .send()
        .await
        .map_err(|e| format!("HTTP HEAD failed for '{url}': {e}"))?;

    let status = resp.status();
    if matches!(
        status,
        StatusCode::METHOD_NOT_ALLOWED | StatusCode::FORBIDDEN | StatusCode::NOT_IMPLEMENTED
    ) {
        // Fallback to GET and drop the response immediately without reading the body stream.
        resp = client
            .get(url.clone())
            .send()
            .await
            .map_err(|e| format!("HTTP GET fallback failed for '{url}': {e}"))?;
    }

    let final_status = resp.status().as_u16();
    let headers = resp
        .headers()
        .iter()
        .map(|(name, val)| {
            (
                name.as_str().to_ascii_lowercase(),
                val.to_str().unwrap_or("").to_owned(),
            )
        })
        .collect();

    Ok((final_status, headers))
}

/// Probes HTTP redirects, HTTPS security headers, `www.` status, and TLS for `domain`.
pub async fn probe_http<D: DnsLookup + ?Sized>(
    dns: &D,
    domain: &str,
    config: &AppConfig,
    spf_report: &SpfReport,
) -> HttpReport {
    let domain_lower = domain.to_ascii_lowercase();
    let mut probe_errors = Vec::new();

    let resolved_domain_ips = match resolve_and_pin_ip(dns, &domain_lower, config).await {
        Ok((_, all_ips)) => all_ips,
        Err(msg) => {
            let code = if msg.contains("SSRF guard blocked") {
                "SSRF_BLOCKED"
            } else {
                "HTTP_DNS_FAILED"
            };
            probe_errors.push(Issue {
                code: code.to_owned(),
                severity: Severity::Error,
                message: msg,
            });
            return audit_http(&RawHttpSnapshot {
                domain: domain_lower,
                probe_errors,
                spf_signals: extract_root_spf_signals(spf_report),
                ..Default::default()
            });
        }
    };

    let www_domain = format!("www.{domain_lower}");
    let (walk_res, www_status) = tokio::join!(
        walk_http_chain(dns, &domain_lower, config),
        probe_www_status(dns, &www_domain, config)
    );

    let mut redirect_chain = walk_res.chain;
    let mut final_headers = walk_res.final_headers;
    let mut final_https_host = walk_res.final_https_host;
    let mut final_https_ip = walk_res.final_https_ip;
    probe_errors.extend(walk_res.errors);

    // If the http:// walk didn't reach an https:// endpoint, probe https://<domain>/ directly.
    if final_https_host.is_none() {
        let https_url_str = format!("https://{domain_lower}/");
        if let Ok((url, host, port)) = validate_hop_url(&https_url_str, None)
            && let Ok((pinned_ip, _)) = resolve_and_pin_ip(dns, host.as_str(), config).await
        {
            match send_header_only_request(&url, host.as_str(), pinned_ip, port, config).await {
                Ok((status, headers)) => {
                    if redirect_chain.is_empty() {
                        redirect_chain.push(RedirectHop {
                            url: url.to_string(),
                            status,
                            location: None,
                        });
                    }
                    final_headers = headers;
                    final_https_host = Some(host.into_inner());
                    final_https_ip = Some(pinned_ip);
                }
                Err(msg) => {
                    probe_errors.push(Issue {
                        code: "HTTPS_PROBE_FAILED".to_owned(),
                        severity: Severity::Warn,
                        message: msg,
                    });
                }
            }
        }
    }

    let tls = match (final_https_host, final_https_ip) {
        (Some(host), Some(pinned_ip)) => {
            match tls::probe_tls(
                &host,
                pinned_ip,
                443,
                Duration::from_secs(config.connect_timeout_secs),
                Duration::from_secs(config.request_timeout_secs),
            )
            .await
            {
                Ok(info) => Some(info),
                Err(msg) => {
                    probe_errors.push(Issue {
                        code: "TLS_PROBE_FAILED".to_owned(),
                        severity: Severity::Warn,
                        message: msg,
                    });
                    None
                }
            }
        }
        _ => None,
    };

    audit_http(&RawHttpSnapshot {
        domain: domain_lower,
        redirect_chain,
        www_status,
        tls,
        final_headers,
        probe_errors,
        spf_signals: extract_root_spf_signals(spf_report),
        resolved_domain_ips,
    })
}

struct WalkResult {
    chain: Vec<RedirectHop>,
    final_headers: Vec<(String, String)>,
    final_https_host: Option<String>,
    final_https_ip: Option<IpAddr>,
    errors: Vec<Issue>,
}

async fn walk_http_chain<D: DnsLookup + ?Sized>(
    dns: &D,
    domain: &str,
    config: &AppConfig,
) -> WalkResult {
    let mut chain = Vec::new();
    let mut errors = Vec::new();
    let mut current_raw = format!("http://{domain}/");
    let mut base_url: Option<Url> = None;

    for hop_idx in 0..=MAX_REDIRECT_HOPS {
        let (url, host, port) = match validate_hop_url(&current_raw, base_url.as_ref()) {
            Ok(v) => v,
            Err(msg) => {
                errors.push(Issue {
                    code: "REDIRECT_BLOCKED".to_owned(),
                    severity: Severity::Warn,
                    message: msg,
                });
                break;
            }
        };

        let (pinned_ip, _) = match resolve_and_pin_ip(dns, host.as_str(), config).await {
            Ok(v) => v,
            Err(msg) => {
                let code = if msg.contains("SSRF guard blocked") {
                    "SSRF_BLOCKED"
                } else {
                    "HTTP_DNS_FAILED"
                };
                errors.push(Issue {
                    code: code.to_owned(),
                    severity: Severity::Error,
                    message: msg,
                });
                break;
            }
        };

        let (status, headers) =
            match send_header_only_request(&url, host.as_str(), pinned_ip, port, config).await {
                Ok(v) => v,
                Err(msg) => {
                    errors.push(Issue {
                        code: "HTTP_PROBE_FAILED".to_owned(),
                        severity: Severity::Warn,
                        message: msg,
                    });
                    break;
                }
            };

        let location = headers
            .iter()
            .find(|(k, _)| k == "location")
            .map(|(_, v)| v.clone());

        chain.push(RedirectHop {
            url: url.to_string(),
            status,
            location: location.clone(),
        });

        let is_redirect = (300..400).contains(&status);
        if is_redirect && let Some(loc) = location {
            if hop_idx == MAX_REDIRECT_HOPS {
                errors.push(Issue {
                    code: "TOO_MANY_REDIRECTS".to_owned(),
                    severity: Severity::Warn,
                    message: format!("Exceeded maximum of {MAX_REDIRECT_HOPS} redirect hops."),
                });
                return WalkResult {
                    chain,
                    final_headers: headers,
                    final_https_host: None,
                    final_https_ip: None,
                    errors,
                };
            }
            current_raw = loc;
            base_url = Some(url);
            continue;
        }

        let (final_https_host, final_https_ip) = if url.scheme() == "https" {
            (Some(host.into_inner()), Some(pinned_ip))
        } else {
            (None, None)
        };

        return WalkResult {
            chain,
            final_headers: headers,
            final_https_host,
            final_https_ip,
            errors,
        };
    }

    WalkResult {
        chain,
        final_headers: Vec::new(),
        final_https_host: None,
        final_https_ip: None,
        errors,
    }
}

async fn probe_www_status<D: DnsLookup + ?Sized>(
    dns: &D,
    www_domain: &str,
    config: &AppConfig,
) -> Option<u16> {
    let url_str = format!("https://{www_domain}/");
    let (url, host, port) = validate_hop_url(&url_str, None).ok()?;
    let (pinned_ip, _) = resolve_and_pin_ip(dns, host.as_str(), config).await.ok()?;
    let (status, _) = send_header_only_request(&url, host.as_str(), pinned_ip, port, config)
        .await
        .ok()?;
    Some(status)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::mock::MockDns;

    #[test]
    fn validate_hop_url_enforces_scheme_port_fqdn_and_userinfo() {
        let ok = validate_hop_url("https://example.com/", None).unwrap();
        assert_eq!(ok.1.as_str(), "example.com");
        assert_eq!(ok.2, 443);

        let base = Url::parse("http://example.com/").unwrap();
        let joined = validate_hop_url("/login", Some(&base)).unwrap();
        assert_eq!(joined.0.as_str(), "http://example.com/login");
        assert_eq!(joined.2, 80);

        assert!(validate_hop_url("ftp://example.com/", None).is_err());
        assert!(validate_hop_url("file:///etc/passwd", None).is_err());
        assert!(validate_hop_url("https://example.com:8080/", None).is_err());
        assert!(validate_hop_url("http://169.254.169.254/latest/meta-data", None).is_err());
        assert!(validate_hop_url("http://foo.local/", None).is_err());
        assert!(validate_hop_url("https://user:pass@example.com/", None).is_err());
    }

    #[tokio::test]
    async fn probe_http_blocks_private_and_metadata_ips_via_ssrf_guard() {
        let dns = MockDns::new().with_ips(
            "rebind.example",
            vec![
                "169.254.169.254".parse().unwrap(),
                "127.0.0.1".parse().unwrap(),
            ],
        );
        let cfg = AppConfig::default();
        let empty_spf = SpfReport {
            records_found: 0,
            raw: None,
            total_lookups: 0,
            void_lookups: 0,
            all_qualifier: None,
            tree: None,
            issues: Vec::new(),
        };

        let report = probe_http(&dns, "rebind.example", &cfg, &empty_spf).await;
        assert!(report.redirect_chain.is_empty());
        assert!(report.tls.is_none());
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.code == "SSRF_BLOCKED" && i.severity == Severity::Error)
        );
    }
}

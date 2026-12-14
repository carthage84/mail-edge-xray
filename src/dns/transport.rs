//! Passive DNS transport security checks: CAA, MTA-STS (TXT + policy file), and SMTP TLS-RPT.

use std::net::SocketAddr;
use std::time::Duration;

use reqwest::redirect::Policy;

use crate::config::AppConfig;
use crate::dns::{DnsError, DnsLookup};
use crate::domain::parent_domains_up_to_org;
use crate::http_probe::{PROBE_HEADER_NAME, PROBE_HEADER_VALUE, USER_AGENT};
use crate::model::{CaaReport, Issue, MtaStsReport, Severity};
use crate::net_guard::validate_resolved_ips;

const MAX_MTA_STS_POLICY_BYTES: usize = 4096;

/// Audits CAA (Certificate Authority Authorization) records for `domain`, climbing up to the organizational domain per RFC 8659 §3.
pub async fn analyze_caa<D: DnsLookup + ?Sized>(dns: &D, domain: &str) -> CaaReport {
    let domain_lower = domain.to_ascii_lowercase();
    match dns.caa(&domain_lower).await {
        Ok(records) if !records.is_empty() => {
            return build_caa_report(records, None);
        }
        Ok(_) | Err(DnsError::NxDomain | DnsError::NoData) => {}
        Err(DnsError::LookupFailed(msg)) => {
            return CaaReport {
                found: false,
                records: Vec::new(),
                inherited_from: None,
                issues: vec![Issue {
                    code: "CAA_LOOKUP_FAILED".to_owned(),
                    severity: Severity::Warn,
                    message: format!("Failed to query CAA records for {domain_lower}: {msg}"),
                }],
            };
        }
    }

    for parent in parent_domains_up_to_org(&domain_lower) {
        match dns.caa(&parent).await {
            Ok(records) if !records.is_empty() => {
                return build_caa_report(records, Some(parent));
            }
            Ok(_) | Err(DnsError::NxDomain | DnsError::NoData) => continue,
            Err(DnsError::LookupFailed(msg)) => {
                return CaaReport {
                    found: false,
                    records: Vec::new(),
                    inherited_from: None,
                    issues: vec![Issue {
                        code: "CAA_LOOKUP_FAILED".to_owned(),
                        severity: Severity::Warn,
                        message: format!("Failed to query parent CAA records for {parent}: {msg}"),
                    }],
                };
            }
        }
    }

    CaaReport {
        found: false,
        records: Vec::new(),
        inherited_from: None,
        issues: vec![Issue {
            code: "NO_CAA_RECORD".to_owned(),
            severity: Severity::Info,
            message: "No CAA record found; any trusted CA can issue certificates for this domain."
                .to_owned(),
        }],
    }
}

fn build_caa_report(records: Vec<String>, inherited_from: Option<String>) -> CaaReport {
    let has_issue = records.iter().any(|rec| caa_tag_is(rec, "issue"));
    let has_issuewild = records.iter().any(|rec| caa_tag_is(rec, "issuewild"));
    let mut issues = Vec::new();
    if !has_issue && !has_issuewild {
        issues.push(Issue {
            code: "CAA_NO_ISSUE_TAG".to_owned(),
            severity: Severity::Warn,
            message: "CAA records contain only reporting/other tags (e.g. iodef) without 'issue' or 'issuewild'; any CA can still issue certificates.".to_owned(),
        });
    } else if !has_issue && has_issuewild {
        issues.push(Issue {
            code: "CAA_ISSUEWILD_ONLY".to_owned(),
            severity: Severity::Warn,
            message: "CAA records publish 'issuewild' without 'issue'; non-wildcard certificates remain unrestricted by any CA (RFC 8659 §4.3).".to_owned(),
        });
    }
    CaaReport {
        found: true,
        records,
        inherited_from,
        issues,
    }
}

fn caa_tag_is(record: &str, expected: &str) -> bool {
    let mut parts = record.split_whitespace();
    let _flags = parts.next();
    parts
        .next()
        .is_some_and(|tag| tag.eq_ignore_ascii_case(expected))
}

/// Checks `_mta-sts.<domain>` TXT, fetches `https://mta-sts.<domain>/.well-known/mta-sts.txt`
/// (SSRF-guarded, 4 KB cap), and audits `_smtp._tls.<domain>` TLS-RPT TXT records.
pub async fn analyze_mta_sts<D: DnsLookup + ?Sized>(
    dns: &D,
    domain: &str,
    has_active_mx: bool,
    config: &AppConfig,
) -> MtaStsReport {
    if !has_active_mx {
        return MtaStsReport {
            found: false,
            id: None,
            raw: None,
            policy_mode: None,
            tls_rpt_found: false,
            tls_rpt_raw: None,
            issues: Vec::new(),
        };
    }

    let domain_lower = domain.to_ascii_lowercase();
    let sts_host = format!("_mta-sts.{domain_lower}");
    let rpt_host = format!("_smtp._tls.{domain_lower}");

    let (sts_res, rpt_res) = tokio::join!(dns.txt(&sts_host), dns.txt(&rpt_host));

    let mut issues = Vec::new();

    let sts_raw = match sts_res {
        Ok(records) => records.into_iter().find(|r| is_mta_sts_record(r)),
        Err(_) => None,
    };

    let (found, id) = if let Some(ref raw) = sts_raw {
        let parsed_id = extract_tag(raw, "id");
        if parsed_id.as_deref().is_none_or(|v| v.is_empty()) {
            issues.push(Issue {
                code: "INVALID_MTA_STS".to_owned(),
                severity: Severity::Warn,
                message: format!("MTA-STS record at {sts_host} is missing a valid 'id=' tag."),
            });
            (true, None)
        } else {
            (true, parsed_id)
        }
    } else {
        issues.push(Issue {
            code: "NO_MTA_STS".to_owned(),
            severity: Severity::Info,
            message: format!(
                "No MTA-STS TXT record at {sts_host}; consider publishing MTA-STS to enforce inbound SMTP TLS."
            ),
        });
        (false, None)
    };

    let mut policy_mode = None;
    if found {
        match fetch_mta_sts_policy(dns, &domain_lower, config).await {
            Ok(mode) => {
                match mode.as_str() {
                    "enforce" => {}
                    "testing" => issues.push(Issue {
                        code: "MTA_STS_TESTING_MODE".to_owned(),
                        severity: Severity::Info,
                        message: format!(
                            "MTA-STS policy for {domain_lower} is in 'testing' mode; switch to 'enforce' once TLS-RPT reports are clean."
                        ),
                    }),
                    "none" => issues.push(Issue {
                        code: "MTA_STS_NONE_MODE".to_owned(),
                        severity: Severity::Warn,
                        message: format!(
                            "MTA-STS policy for {domain_lower} is set to 'mode: none', so inbound SMTP TLS is not enforced."
                        ),
                    }),
                    other => issues.push(Issue {
                        code: "MTA_STS_POLICY_FETCH_FAILED".to_owned(),
                        severity: Severity::Warn,
                        message: format!(
                            "MTA-STS policy at mta-sts.{domain_lower} has unrecognized mode '{other}'."
                        ),
                    }),
                }
                policy_mode = Some(mode);
            }
            Err(err) => {
                issues.push(Issue {
                    code: "MTA_STS_POLICY_FETCH_FAILED".to_owned(),
                    severity: Severity::Warn,
                    message: format!(
                        "Found _mta-sts TXT record, but could not verify https://mta-sts.{domain_lower}/.well-known/mta-sts.txt ({err})."
                    ),
                });
            }
        }
    }

    let tls_rpt_raw = match rpt_res {
        Ok(records) => records.into_iter().find(|r| is_tls_rpt_record(r)),
        Err(_) => None,
    };

    let tls_rpt_found = if let Some(ref raw) = tls_rpt_raw {
        let has_rua = extract_tag(raw, "rua").is_some_and(|v| !v.is_empty());
        if !has_rua {
            issues.push(Issue {
                code: "INVALID_TLS_RPT".to_owned(),
                severity: Severity::Warn,
                message: format!(
                    "SMTP TLS-RPT record at {rpt_host} is missing a 'rua=' destination."
                ),
            });
        }
        true
    } else {
        issues.push(Issue {
            code: "NO_TLS_RPT".to_owned(),
            severity: Severity::Info,
            message: format!(
                "No SMTP TLS-RPT record at {rpt_host}; consider adding one to receive TLS failure reports."
            ),
        });
        false
    };

    MtaStsReport {
        found,
        id,
        raw: sts_raw,
        policy_mode,
        tls_rpt_found,
        tls_rpt_raw,
        issues,
    }
}

async fn fetch_mta_sts_policy<D: DnsLookup + ?Sized>(
    dns: &D,
    domain: &str,
    config: &AppConfig,
) -> Result<String, String> {
    let policy_host = format!("mta-sts.{domain}");
    let raw_ips = dns
        .ips(&policy_host)
        .await
        .map_err(|e| format!("DNS failed for {policy_host}: {e}"))?;
    let valid_ips = validate_resolved_ips(
        &raw_ips,
        &policy_host,
        &config.blocked_ips,
        &config.self_allowlist,
    )
    .map_err(|reason| format!("SSRF guard blocked {policy_host}: {reason}"))?;
    let pinned_ip = valid_ips
        .iter()
        .copied()
        .find(|ip| ip.is_ipv4())
        .unwrap_or(valid_ips[0]);

    let url = format!("https://{policy_host}/.well-known/mta-sts.txt");
    let client = reqwest::Client::builder()
        .redirect(Policy::none())
        .resolve(&policy_host, SocketAddr::new(pinned_ip, 443))
        .pool_max_idle_per_host(0)
        .connect_timeout(Duration::from_secs(config.connect_timeout_secs))
        .timeout(Duration::from_secs(config.request_timeout_secs))
        .user_agent(USER_AGENT)
        .build()
        .map_err(|e| format!("failed to build HTTP client: {e}"))?;

    let mut resp = client
        .get(&url)
        .header(PROBE_HEADER_NAME, PROBE_HEADER_VALUE)
        .send()
        .await
        .map_err(|e| format!("HTTPS fetch failed: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status().as_u16()));
    }

    let mut buf = Vec::with_capacity(512);
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("body read failed: {e}"))?
    {
        let remaining = MAX_MTA_STS_POLICY_BYTES.saturating_sub(buf.len());
        if remaining == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..chunk.len().min(remaining)]);
    }

    let text = String::from_utf8_lossy(&buf);
    parse_mta_sts_policy_mode(&text).ok_or_else(|| "policy file missing valid 'mode:'".to_owned())
}

/// Extracts `mode` (`enforce`, `testing`, or `none`) from an RFC 8461 `mta-sts.txt` policy file.
pub fn parse_mta_sts_policy_mode(body: &str) -> Option<String> {
    let mut has_version = false;
    let mut mode: Option<String> = None;
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_ascii_lowercase();
            if key == "version" && val == "stsv1" {
                has_version = true;
            } else if key == "mode" && !val.is_empty() && mode.is_none() {
                mode = Some(val);
            }
        }
    }
    if has_version { mode } else { None }
}

fn is_mta_sts_record(rec: &str) -> bool {
    let trimmed = rec.trim();
    trimmed.eq_ignore_ascii_case("v=stsv1")
        || trimmed.get(..8).is_some_and(|p| {
            p.eq_ignore_ascii_case("v=stsv1;") || p.eq_ignore_ascii_case("v=stsv1 ")
        })
}

fn is_tls_rpt_record(rec: &str) -> bool {
    let trimmed = rec.trim();
    trimmed.eq_ignore_ascii_case("v=tlsrptv1")
        || trimmed.get(..11).is_some_and(|p| {
            p.eq_ignore_ascii_case("v=tlsrptv1;") || p.eq_ignore_ascii_case("v=tlsrptv1 ")
        })
}

fn extract_tag(raw: &str, key: &str) -> Option<String> {
    for segment in raw.split(';') {
        if let Some((k, v)) = segment.trim().split_once('=')
            && k.trim().eq_ignore_ascii_case(key)
        {
            return Some(v.trim().to_owned());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::mock::MockDns;

    #[tokio::test]
    async fn caa_present_and_missing() {
        let dns = MockDns::new()
            .with_caa("example.com", vec!["0 issue \"letsencrypt.org\""])
            .with_caa(
                "iodef-only.com",
                vec!["0 iodef \"mailto:sec@iodef-only.com\""],
            )
            .with_caa("wild-only.com", vec!["0 issuewild \"letsencrypt.org\""]);
        let present = analyze_caa(&dns, "example.com").await;
        assert!(present.found);
        assert_eq!(present.records.len(), 1);
        assert!(present.issues.is_empty());

        let iodef_only = analyze_caa(&dns, "iodef-only.com").await;
        assert!(iodef_only.found);
        assert!(
            iodef_only
                .issues
                .iter()
                .any(|i| i.code == "CAA_NO_ISSUE_TAG" && i.severity == Severity::Warn)
        );

        let wild_only = analyze_caa(&dns, "wild-only.com").await;
        assert!(wild_only.found);
        assert!(
            wild_only
                .issues
                .iter()
                .any(|i| i.code == "CAA_ISSUEWILD_ONLY" && i.severity == Severity::Warn)
        );

        let missing = analyze_caa(&dns, "other.com").await;
        assert!(!missing.found);
        assert!(missing.records.is_empty());
        assert!(missing.inherited_from.is_none());
        assert_eq!(missing.issues[0].code, "NO_CAA_RECORD");
        assert_eq!(missing.issues[0].severity, Severity::Info);
    }

    #[tokio::test]
    async fn caa_inherits_from_parent_up_to_org_domain_and_stops_before_public_suffix() {
        let dns = MockDns::new()
            .with_caa("example.co.uk", vec!["0 issue \"letsencrypt.org\""])
            .with_caa("co.uk", vec!["0 issue \"wrong.example\""]);

        let sub = analyze_caa(&dns, "a.b.example.co.uk").await;
        assert!(sub.found);
        assert_eq!(sub.inherited_from.as_deref(), Some("example.co.uk"));
        assert!(sub.issues.is_empty());

        let unrelated = analyze_caa(&dns, "unrelated.co.uk").await;
        assert!(!unrelated.found);
        assert!(unrelated.inherited_from.is_none());
    }

    #[test]
    fn parses_mta_sts_policy_mode() {
        let enforce = "version: STSv1\nmode: enforce\nmx: *.mail.example.com\nmax_age: 604800\n";
        assert_eq!(
            parse_mta_sts_policy_mode(enforce).as_deref(),
            Some("enforce")
        );

        let testing = "version: STSv1\r\nmode: testing\r\nmx: mx.example.com\r\nmax_age: 86400\r\n";
        assert_eq!(
            parse_mta_sts_policy_mode(testing).as_deref(),
            Some("testing")
        );

        assert_eq!(parse_mta_sts_policy_mode("mode: enforce\n"), None);
    }

    #[tokio::test]
    async fn mta_sts_and_tls_rpt_valid_missing_and_malformed() {
        let cfg = AppConfig::default();
        let valid_dns = MockDns::new()
            .with_txt("_mta-sts.good.test", vec!["v=STSv1; id=20261210T1200"])
            .with_txt(
                "_smtp._tls.good.test",
                vec!["v=TLSRPTv1; rua=mailto:tls@good.test"],
            );
        let good = analyze_mta_sts(&valid_dns, "good.test", true, &cfg).await;
        assert!(good.found);
        assert_eq!(good.id.as_deref(), Some("20261210T1200"));
        assert!(good.tls_rpt_found);
        assert!(
            good.issues
                .iter()
                .any(|i| i.code == "MTA_STS_POLICY_FETCH_FAILED" && i.severity == Severity::Warn)
        );

        let empty_dns = MockDns::new();
        let missing = analyze_mta_sts(&empty_dns, "missing.test", true, &cfg).await;
        assert!(!missing.found);
        assert!(!missing.tls_rpt_found);
        assert!(
            missing
                .issues
                .iter()
                .any(|i| i.code == "NO_MTA_STS" && i.severity == Severity::Info)
        );
        assert!(
            missing
                .issues
                .iter()
                .any(|i| i.code == "NO_TLS_RPT" && i.severity == Severity::Info)
        );

        let bad_dns = MockDns::new()
            .with_txt("_mta-sts.bad.test", vec!["v=STSv1"])
            .with_txt("_smtp._tls.bad.test", vec!["v=TLSRPTv1"]);
        let bad = analyze_mta_sts(&bad_dns, "bad.test", true, &cfg).await;
        assert!(
            bad.issues
                .iter()
                .any(|i| i.code == "INVALID_MTA_STS" && i.severity == Severity::Warn)
        );
        assert!(
            bad.issues
                .iter()
                .any(|i| i.code == "INVALID_TLS_RPT" && i.severity == Severity::Warn)
        );
    }

    #[tokio::test]
    async fn mta_sts_skips_parked_domains() {
        let dns = MockDns::new();
        let res = analyze_mta_sts(&dns, "parked.test", false, &AppConfig::default()).await;
        assert_eq!(dns.query_count(), 0);
        assert!(!res.found);
        assert!(!res.tls_rpt_found);
        assert!(res.issues.is_empty());
    }
}

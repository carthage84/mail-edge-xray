//! Passive DNS transport security checks: CAA, MTA-STS, and SMTP TLS-RPT.

use crate::dns::{DnsError, DnsLookup};
use crate::domain::parent_domains_up_to_org;
use crate::model::{CaaReport, Issue, MtaStsReport, Severity};

/// Audits CAA (Certificate Authority Authorization) records for `domain`, climbing up to the organizational domain per RFC 8659 §3.
pub async fn analyze_caa<D: DnsLookup + ?Sized>(dns: &D, domain: &str) -> CaaReport {
    let domain_lower = domain.to_ascii_lowercase();
    match dns.caa(&domain_lower).await {
        Ok(records) if !records.is_empty() => {
            return CaaReport {
                found: true,
                records,
                inherited_from: None,
                issues: Vec::new(),
            };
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
                return CaaReport {
                    found: true,
                    records,
                    inherited_from: Some(parent),
                    issues: Vec::new(),
                };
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

/// Passively checks `_mta-sts.<domain>` and `_smtp._tls.<domain>` TXT records.
pub async fn analyze_mta_sts<D: DnsLookup + ?Sized>(
    dns: &D,
    domain: &str,
    has_active_mx: bool,
) -> MtaStsReport {
    if !has_active_mx {
        return MtaStsReport {
            found: false,
            id: None,
            raw: None,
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
        tls_rpt_found,
        tls_rpt_raw,
        issues,
    }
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
        let dns = MockDns::new().with_caa("example.com", vec!["0 issue \"letsencrypt.org\""]);
        let present = analyze_caa(&dns, "example.com").await;
        assert!(present.found);
        assert_eq!(present.records.len(), 1);
        assert!(present.issues.is_empty());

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

    #[tokio::test]
    async fn mta_sts_and_tls_rpt_valid_missing_and_malformed() {
        let valid_dns = MockDns::new()
            .with_txt("_mta-sts.good.test", vec!["v=STSv1; id=20261210T1200"])
            .with_txt(
                "_smtp._tls.good.test",
                vec!["v=TLSRPTv1; rua=mailto:tls@good.test"],
            );
        let good = analyze_mta_sts(&valid_dns, "good.test", true).await;
        assert!(good.found);
        assert_eq!(good.id.as_deref(), Some("20261210T1200"));
        assert!(good.tls_rpt_found);
        assert!(good.issues.is_empty(), "unexpected: {:?}", good.issues);

        let empty_dns = MockDns::new();
        let missing = analyze_mta_sts(&empty_dns, "missing.test", true).await;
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
        let bad = analyze_mta_sts(&bad_dns, "bad.test", true).await;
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
        let res = analyze_mta_sts(&dns, "parked.test", false).await;
        assert_eq!(dns.query_count(), 0);
        assert!(!res.found);
        assert!(!res.tls_rpt_found);
        assert!(res.issues.is_empty());
    }
}

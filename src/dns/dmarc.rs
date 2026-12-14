//! DMARC (`_dmarc.<domain>`) record parser and policy auditor (RFC 7489).

use std::collections::BTreeMap;

use crate::dns::{DnsError, DnsLookup};
use crate::domain::organizational_domain;
use crate::model::{DmarcReport, Issue, Severity};

/// Queries and audits `_dmarc.<domain>` TXT records, falling back to the organizational domain per RFC 7489 §6.6.3.
pub async fn analyze_dmarc<D: DnsLookup + ?Sized>(
    dns: &D,
    domain: &str,
    has_active_mx: bool,
) -> DmarcReport {
    let domain_lower = domain.to_ascii_lowercase();
    let dmarc_domain = format!("_dmarc.{domain_lower}");

    let txt_records = match dns.txt(&dmarc_domain).await {
        Ok(records) => records,
        Err(DnsError::NxDomain | DnsError::NoData) => Vec::new(),
        Err(DnsError::LookupFailed(msg)) => {
            return DmarcReport {
                found: false,
                records_found: 0,
                raw: None,
                tags: BTreeMap::new(),
                inherited_from: None,
                issues: vec![Issue {
                    code: "DMARC_LOOKUP_FAILED".to_owned(),
                    severity: Severity::Warn,
                    message: format!("Failed to query DMARC record at {dmarc_domain}: {msg}"),
                }],
            };
        }
    };

    let mut dmarc_records: Vec<String> = txt_records
        .into_iter()
        .filter(|rec| is_dmarc_record(rec))
        .collect();
    let mut active_dmarc_domain = dmarc_domain.clone();
    let mut inherited_from: Option<String> = None;

    // RFC 7489 §6.6.3: if no DMARC record exists on a subdomain, fall back to the organizational domain.
    if dmarc_records.is_empty()
        && let Some(org_domain) = organizational_domain(&domain_lower)
        && org_domain != domain_lower
    {
        let org_dmarc_domain = format!("_dmarc.{org_domain}");
        match dns.txt(&org_dmarc_domain).await {
            Ok(records) => {
                let org_dmarc: Vec<String> = records
                    .into_iter()
                    .filter(|rec| is_dmarc_record(rec))
                    .collect();
                if !org_dmarc.is_empty() {
                    dmarc_records = org_dmarc;
                    active_dmarc_domain = org_dmarc_domain;
                    inherited_from = Some(org_domain);
                }
            }
            Err(DnsError::NxDomain | DnsError::NoData) => {}
            Err(DnsError::LookupFailed(msg)) => {
                return DmarcReport {
                    found: false,
                    records_found: 0,
                    raw: None,
                    tags: BTreeMap::new(),
                    inherited_from: None,
                    issues: vec![Issue {
                        code: "DMARC_LOOKUP_FAILED".to_owned(),
                        severity: Severity::Warn,
                        message: format!(
                            "Failed to query organizational DMARC record at {org_dmarc_domain}: {msg}"
                        ),
                    }],
                };
            }
        }
    }

    let records_found = dmarc_records.len();
    if records_found == 0 {
        let message = if has_active_mx {
            format!(
                "No DMARC record found at {dmarc_domain}; DMARC is required by Gmail, Yahoo, and Microsoft."
            )
        } else {
            format!(
                "No DMARC record found at {dmarc_domain}; even parked domains should publish 'v=DMARC1; p=reject;' to block spoofing."
            )
        };
        return DmarcReport {
            found: false,
            records_found: 0,
            raw: None,
            tags: BTreeMap::new(),
            inherited_from: None,
            issues: vec![Issue {
                code: "MISSING_DMARC".to_owned(),
                severity: Severity::Error,
                message,
            }],
        };
    }

    let mut issues = Vec::new();
    if records_found > 1 {
        issues.push(Issue {
            code: "MULTIPLE_DMARC_RECORDS".to_owned(),
            severity: Severity::Error,
            message: format!(
                "Found {records_found} v=DMARC1 records at {active_dmarc_domain}; RFC 7489 §6.6.3 treats multiple DMARC records as invalid."
            ),
        });
    }

    let raw = dmarc_records[0].clone();
    let (tags, duplicates) = parse_dmarc_tags(&raw);
    for dup_key in duplicates {
        issues.push(Issue {
            code: "DUPLICATE_DMARC_TAG".to_owned(),
            severity: Severity::Warn,
            message: format!(
                "DMARC record at {active_dmarc_domain} contains duplicate '{dup_key}=' tag; keeping first occurrence."
            ),
        });
    }

    validate_dmarc_tags(&tags, has_active_mx, inherited_from.is_some(), &mut issues);

    DmarcReport {
        found: true,
        records_found,
        raw: Some(raw),
        tags,
        inherited_from,
        issues,
    }
}

fn is_dmarc_record(rec: &str) -> bool {
    let trimmed = rec.trim();
    trimmed.eq_ignore_ascii_case("v=dmarc1")
        || trimmed.get(..9).is_some_and(|prefix| {
            prefix.eq_ignore_ascii_case("v=dmarc1;") || prefix.eq_ignore_ascii_case("v=dmarc1 ")
        })
}

fn parse_dmarc_tags(raw: &str) -> (BTreeMap<String, String>, Vec<String>) {
    let mut tags = BTreeMap::new();
    let mut duplicates = Vec::new();
    for segment in raw.split(';') {
        let trimmed = segment.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((key, val)) = trimmed.split_once('=') {
            let k = key.trim().to_ascii_lowercase();
            let v = val.trim().to_owned();
            if !k.is_empty() {
                use std::collections::btree_map::Entry;
                match tags.entry(k) {
                    Entry::Occupied(entry) => {
                        let key = entry.key();
                        if !duplicates.iter().any(|d| d == key) {
                            duplicates.push(key.clone());
                        }
                    }
                    Entry::Vacant(entry) => {
                        entry.insert(v);
                    }
                }
            }
        }
    }
    (tags, duplicates)
}

fn validate_dmarc_tags(
    tags: &BTreeMap<String, String>,
    has_active_mx: bool,
    is_inherited: bool,
    issues: &mut Vec<Issue>,
) {
    // RFC 7489 §6.3: subdomains inheriting an organizational record use `sp=` if present, else `p=`.
    let (policy_tag, effective_policy) = if is_inherited {
        if let Some(sp) = tags.get("sp").filter(|v| !v.trim().is_empty()) {
            ("sp", Some(sp.to_ascii_lowercase()))
        } else {
            ("p", tags.get("p").map(|s| s.to_ascii_lowercase()))
        }
    } else {
        ("p", tags.get("p").map(|s| s.to_ascii_lowercase()))
    };

    match effective_policy.as_deref() {
        Some("none") => {
            let has_rua = tags.get("rua").is_some_and(|v| !v.trim().is_empty());
            let has_ruf = tags.get("ruf").is_some_and(|v| !v.trim().is_empty());
            if !has_rua {
                let message = if has_ruf {
                    format!(
                        "DMARC policy is {policy_tag}=none with ruf= but no rua=; Gmail, Microsoft, and Yahoo ignore forensic (ruf=) reports and only send aggregate (rua=) reports."
                    )
                } else {
                    format!(
                        "DMARC policy is {policy_tag}=none without rua=; monitoring is enabled, but nobody receives aggregate reports."
                    )
                };
                issues.push(Issue {
                    code: "DMARC_NONE_NO_RUA".to_owned(),
                    severity: Severity::Warn,
                    message,
                });
            } else {
                issues.push(Issue {
                    code: "DMARC_MONITORING_ONLY".to_owned(),
                    severity: Severity::Info,
                    message: format!(
                        "DMARC is in monitoring mode ({policy_tag}=none with rua=); ready to enforce {policy_tag}=quarantine or {policy_tag}=reject."
                    ),
                });
            }
            if !has_active_mx {
                issues.push(Issue {
                    code: "PARKED_DMARC_NOT_REJECT".to_owned(),
                    severity: Severity::Warn,
                    message:
                        "Domain has no active MX; enforce 'p=reject' to block domain spoofing."
                            .to_owned(),
                });
            }
        }
        Some("quarantine") => {
            if !has_active_mx {
                issues.push(Issue {
                    code: "PARKED_DMARC_NOT_REJECT".to_owned(),
                    severity: Severity::Warn,
                    message: "Domain has no active MX; prefer 'p=reject' over 'p=quarantine' for non-sending domains.".to_owned(),
                });
            }
        }
        Some("reject") => {}
        _ => {
            issues.push(Issue {
                code: "INVALID_DMARC_POLICY".to_owned(),
                severity: Severity::Error,
                message: format!(
                    "DMARC record is missing a valid '{policy_tag}=' policy (must be none, quarantine, or reject)."
                ),
            });
        }
    }

    if let Some(pct_raw) = tags.get("pct") {
        match pct_raw.parse::<u8>() {
            Ok(pct) if pct <= 100 => {
                if pct < 100 {
                    issues.push(Issue {
                        code: "DMARC_PARTIAL_PCT".to_owned(),
                        severity: Severity::Warn,
                        message: format!(
                            "DMARC policy applies to only {pct}% of messages (pct={pct}); raise to 100 when ready."
                        ),
                    });
                }
            }
            _ => {
                issues.push(Issue {
                    code: "INVALID_DMARC_PCT".to_owned(),
                    severity: Severity::Error,
                    message: format!("Invalid DMARC 'pct={pct_raw}' value (must be 0..=100)."),
                });
            }
        }
    }

    for align_key in ["adkim", "aspf"] {
        if let Some(val) = tags.get(align_key) {
            let lower = val.to_ascii_lowercase();
            if lower != "r" && lower != "s" {
                issues.push(Issue {
                    code: "INVALID_DMARC_ALIGNMENT".to_owned(),
                    severity: Severity::Warn,
                    message: format!(
                        "Invalid DMARC '{align_key}={val}' alignment mode (expected 'r' or 's')."
                    ),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::mock::MockDns;

    #[tokio::test]
    async fn missing_dmarc_for_active_and_parked_domains() {
        let dns = MockDns::new().with_txt_err("_dmarc.example.com", DnsError::NxDomain);

        let active = analyze_dmarc(&dns, "example.com", true).await;
        assert!(!active.found);
        assert_eq!(active.records_found, 0);
        assert_eq!(active.issues[0].code, "MISSING_DMARC");
        assert_eq!(active.issues[0].severity, Severity::Error);

        let parked = analyze_dmarc(&dns, "example.com", false).await;
        assert_eq!(parked.issues[0].code, "MISSING_DMARC");
        assert!(parked.issues[0].message.contains("p=reject"));
    }

    #[tokio::test]
    async fn multiple_dmarc_records_is_error() {
        let dns = MockDns::new().with_txt(
            "_dmarc.example.com",
            vec!["v=DMARC1; p=quarantine", "v=DMARC1; p=reject"],
        );

        let report = analyze_dmarc(&dns, "example.com", true).await;
        assert_eq!(report.records_found, 2);
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.code == "MULTIPLE_DMARC_RECORDS" && i.severity == Severity::Error)
        );
    }

    #[tokio::test]
    async fn p_none_without_and_with_rua() {
        let no_rua = MockDns::new().with_txt("_dmarc.a.test", vec!["v=DMARC1; p=none"]);
        let r1 = analyze_dmarc(&no_rua, "a.test", true).await;
        assert!(
            r1.issues
                .iter()
                .any(|i| i.code == "DMARC_NONE_NO_RUA" && i.severity == Severity::Warn)
        );

        let with_rua = MockDns::new().with_txt(
            "_dmarc.b.test",
            vec!["v=DMARC1; p=none; rua=mailto:dmarc@b.test"],
        );
        let r2 = analyze_dmarc(&with_rua, "b.test", true).await;
        assert!(
            r2.issues
                .iter()
                .any(|i| i.code == "DMARC_MONITORING_ONLY" && i.severity == Severity::Info)
        );
    }

    #[tokio::test]
    async fn p_none_with_ruf_without_rua_explains_forensic_ignored() {
        let dns = MockDns::new().with_txt(
            "_dmarc.c.test",
            vec!["v=DMARC1; p=none; pct=100; ruf=mailto:ben@c.test; fo=1"],
        );
        let report = analyze_dmarc(&dns, "c.test", true).await;
        let issue = report
            .issues
            .iter()
            .find(|i| i.code == "DMARC_NONE_NO_RUA" && i.severity == Severity::Warn)
            .expect("DMARC_NONE_NO_RUA warning");
        assert!(issue.message.contains("forensic (ruf=)"));
        assert!(issue.message.contains("aggregate (rua=)"));
    }

    #[tokio::test]
    async fn pct_and_alignment_and_clean_policies() {
        let partial =
            MockDns::new().with_txt("_dmarc.p.test", vec!["v=DMARC1; p=quarantine; pct=50"]);
        let rp = analyze_dmarc(&partial, "p.test", true).await;
        assert!(
            rp.issues
                .iter()
                .any(|i| i.code == "DMARC_PARTIAL_PCT" && i.severity == Severity::Warn)
        );

        let bad_pct =
            MockDns::new().with_txt("_dmarc.bp.test", vec!["v=DMARC1; p=reject; pct=150"]);
        let rbp = analyze_dmarc(&bad_pct, "bp.test", true).await;
        assert!(
            rbp.issues
                .iter()
                .any(|i| i.code == "INVALID_DMARC_PCT" && i.severity == Severity::Error)
        );

        let clean = MockDns::new().with_txt(
            "_dmarc.clean.test",
            vec!["v=DMARC1; p=reject; sp=reject; pct=100; adkim=s; aspf=r; rua=mailto:d@clean.test; ruf=mailto:f@clean.test; fo=1"],
        );
        let rc = analyze_dmarc(&clean, "clean.test", true).await;
        assert!(rc.found);
        assert!(rc.issues.is_empty(), "unexpected: {:?}", rc.issues);
        assert_eq!(rc.tags.get("p").map(String::as_str), Some("reject"));
        assert_eq!(rc.tags.get("sp").map(String::as_str), Some("reject"));
        assert_eq!(rc.tags.get("pct").map(String::as_str), Some("100"));
        assert_eq!(rc.tags.get("adkim").map(String::as_str), Some("s"));
        assert_eq!(rc.tags.get("aspf").map(String::as_str), Some("r"));
        assert_eq!(rc.tags.get("fo").map(String::as_str), Some("1"));
    }

    #[tokio::test]
    async fn parked_domain_with_quarantine_and_invalid_tags() {
        let parked_q =
            MockDns::new().with_txt("_dmarc.parked.test", vec!["v=DMARC1; p=quarantine"]);
        let r_parked = analyze_dmarc(&parked_q, "parked.test", false).await;
        assert!(
            r_parked
                .issues
                .iter()
                .any(|i| i.code == "PARKED_DMARC_NOT_REJECT" && i.severity == Severity::Warn)
        );

        let bad_tags = MockDns::new().with_txt(
            "_dmarc.bad.test",
            vec!["v=DMARC1; p=bogus; adkim=x; aspf=y"],
        );
        let r_bad = analyze_dmarc(&bad_tags, "bad.test", true).await;
        assert!(
            r_bad
                .issues
                .iter()
                .any(|i| i.code == "INVALID_DMARC_POLICY" && i.severity == Severity::Error)
        );
        assert_eq!(
            r_bad
                .issues
                .iter()
                .filter(|i| i.code == "INVALID_DMARC_ALIGNMENT")
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn subdomain_inherits_org_dmarc_with_and_without_sp() {
        // Subdomain inherits org p=reject when sp= is absent.
        let dns_p = MockDns::new().with_txt(
            "_dmarc.ycombinator.com",
            vec!["v=DMARC1; p=reject; rua=mailto:dmarc@ycombinator.com"],
        );
        let r_p = analyze_dmarc(&dns_p, "news.ycombinator.com", true).await;
        assert!(r_p.found);
        assert_eq!(r_p.inherited_from.as_deref(), Some("ycombinator.com"));
        assert!(r_p.issues.is_empty(), "unexpected: {:?}", r_p.issues);

        // Subdomain respects sp=none overriding org p=reject.
        let dns_sp_none =
            MockDns::new().with_txt("_dmarc.example.co.uk", vec!["v=DMARC1; p=reject; sp=none;"]);
        let r_sp_none = analyze_dmarc(&dns_sp_none, "mail.example.co.uk", true).await;
        assert!(r_sp_none.found);
        assert_eq!(r_sp_none.inherited_from.as_deref(), Some("example.co.uk"));
        assert!(
            r_sp_none
                .issues
                .iter()
                .any(|i| i.code == "DMARC_NONE_NO_RUA" && i.severity == Severity::Warn)
        );
        assert!(!r_sp_none.issues.iter().any(|i| i.code == "MISSING_DMARC"));

        // Subdomain respects sp=reject overriding org p=none.
        let dns_sp_reject = MockDns::new().with_txt(
            "_dmarc.github.com",
            vec!["v=DMARC1; p=none; sp=reject; rua=mailto:dmarc@github.com"],
        );
        let r_sp_reject = analyze_dmarc(&dns_sp_reject, "www.github.com", true).await;
        assert!(r_sp_reject.found);
        assert_eq!(r_sp_reject.inherited_from.as_deref(), Some("github.com"));
        assert!(
            r_sp_reject.issues.is_empty(),
            "sp=reject should override p=none: {:?}",
            r_sp_reject.issues
        );
    }

    #[tokio::test]
    async fn apex_on_two_part_tld_does_not_query_public_suffix() {
        let dns = MockDns::new().with_txt("_dmarc.co.uk", vec!["v=DMARC1; p=reject"]);
        let report = analyze_dmarc(&dns, "example.co.uk", true).await;
        assert!(!report.found);
        assert!(report.inherited_from.is_none());
        assert_eq!(dns.query_count(), 1);
        assert!(report.issues.iter().any(|i| i.code == "MISSING_DMARC"));
    }

    #[tokio::test]
    async fn duplicate_dmarc_tags_keep_first_occurrence_and_warn() {
        let dns = MockDns::new().with_txt(
            "_dmarc.dup.test",
            vec!["v=DMARC1; p=none; p=reject; rua=mailto:dmarc@dup.test"],
        );
        let report = analyze_dmarc(&dns, "dup.test", true).await;
        assert_eq!(report.tags.get("p").map(String::as_str), Some("none"));
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.code == "DUPLICATE_DMARC_TAG" && i.severity == Severity::Warn)
        );
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.code == "DMARC_MONITORING_ONLY")
        );
    }
}

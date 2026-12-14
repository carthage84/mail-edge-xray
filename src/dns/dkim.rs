//! Passive, concurrent DKIM selector prober (`<selector>._domainkey.<domain>`).

use std::collections::HashSet;

use futures_util::future::join_all;

use crate::dns::DnsLookup;
use crate::model::{DkimProbeResult, DkimReport, Issue, Severity};

/// Honest disclosure shown in the UI: DKIM selectors cannot be enumerated publicly via DNS.
pub const DKIM_HONEST_NOTE: &str = "DKIM selectors cannot be enumerated publicly via DNS — probed standard selectors for detected providers.";

/// Returns the ordered list of standard DKIM selectors to probe for `provider`.
pub fn selectors_for_provider(provider: &str) -> Vec<&'static str> {
    match provider {
        "Microsoft 365" => vec![
            "selector1",
            "selector2",
            "default",
            "s1",
            "s2",
            "k1",
            "dkim",
            "mail",
        ],
        "Google Workspace" => vec!["google", "default", "s1", "s2", "k1", "dkim", "mail"],
        "Proton Mail" => vec![
            "protonmail",
            "protonmail2",
            "protonmail3",
            "default",
            "s1",
            "s2",
            "k1",
            "dkim",
            "mail",
        ],
        "Fastmail" => vec![
            "fm1", "fm2", "fm3", "default", "s1", "s2", "k1", "dkim", "mail",
        ],
        "Zoho Mail" => vec!["zmail", "zoho", "default", "s1", "s2", "k1", "dkim", "mail"],
        _ => vec![
            "default",
            "x",
            "google",
            "selector1",
            "selector2",
            "s1",
            "s2",
            "k1",
            "dkim",
            "mail",
        ],
    }
}

/// Returns deduplicated DKIM selectors tailored to both the MX provider and ESPs seen in SPF.
pub fn selectors_for_context(provider: &str, spf_domains: &[String]) -> Vec<&'static str> {
    const SPF_ESP_SELECTORS: &[(&[&str], &[&str])] = &[
        (&["servers.mcsv.net"], &["k1", "k2", "k3"]),
        (&["hubspotemail.net"], &["hs1", "hs2"]),
        (&["klaviyomail.com", "klaviyo.com"], &["kl", "kl2"]),
        (&["sendgrid.net"], &["s1", "s2"]),
        (&["spf.protection.outlook.com"], &["selector1", "selector2"]),
        (&["_spf.google.com"], &["google"]),
    ];

    let mut result = Vec::new();
    let mut seen = HashSet::new();

    for sel in selectors_for_provider(provider) {
        if seen.insert(sel) {
            result.push(sel);
        }
    }

    for (suffixes, extras) in SPF_ESP_SELECTORS {
        let matched = spf_domains.iter().any(|domain| {
            let d = domain.trim_end_matches('.').to_ascii_lowercase();
            suffixes
                .iter()
                .any(|suffix| d == *suffix || d.ends_with(&format!(".{suffix}")))
        });
        if matched {
            for &sel in *extras {
                if seen.insert(sel) {
                    result.push(sel);
                }
            }
        }
    }

    result
}

/// Concurrently probes standard DKIM selectors for `domain` based on `detected_provider` and `spf_domains`.
pub async fn probe_dkim<D: DnsLookup + ?Sized>(
    dns: &D,
    domain: &str,
    detected_provider: &str,
    has_active_mx: bool,
    spf_domains: &[String],
) -> DkimReport {
    if !has_active_mx {
        return DkimReport {
            note: "Skipped DKIM selector probing because domain has no active MX records."
                .to_owned(),
            probed: Vec::new(),
            issues: Vec::new(),
        };
    }

    let domain_lower = domain.to_ascii_lowercase();
    let selectors = selectors_for_context(detected_provider, spf_domains);

    let futures = selectors.into_iter().map(|selector| {
        let fqdn = format!("{selector}._domainkey.{domain_lower}");
        async move {
            let (cname_res, txt_res) = tokio::join!(dns.cname(&fqdn), dns.txt(&fqdn));

            let mut saw_active = false;
            let mut saw_revoked = false;
            if let Ok(records) = &txt_res {
                for rec in records {
                    match classify_dkim_txt(rec) {
                        DkimTxtState::Active => saw_active = true,
                        DkimTxtState::Revoked => saw_revoked = true,
                        DkimTxtState::NonDkim => {}
                    }
                }
            }

            if saw_active {
                if let Ok(Some(target)) = cname_res {
                    return (
                        DkimProbeResult {
                            selector: selector.to_owned(),
                            found: true,
                            record_type: Some("CNAME".to_owned()),
                            target: Some(target),
                        },
                        false,
                    );
                }
                return (
                    DkimProbeResult {
                        selector: selector.to_owned(),
                        found: true,
                        record_type: Some("TXT".to_owned()),
                        target: None,
                    },
                    false,
                );
            }

            (
                DkimProbeResult {
                    selector: selector.to_owned(),
                    found: false,
                    record_type: None,
                    target: None,
                },
                saw_revoked,
            )
        }
    });

    let probe_outcomes = join_all(futures).await;
    let mut probed = Vec::with_capacity(probe_outcomes.len());
    let mut issues = Vec::new();
    for (result, revoked) in probe_outcomes {
        if revoked {
            issues.push(Issue {
                code: "DKIM_KEY_REVOKED".to_owned(),
                severity: Severity::Info,
                message: format!(
                    "DKIM selector '{}._domainkey.{domain_lower}' has an explicitly revoked key (empty 'p=' tag per RFC 6376 §3.6.1).",
                    result.selector
                ),
            });
        }
        probed.push(result);
    }
    let mut note = DKIM_HONEST_NOTE.to_owned();

    if detected_provider == "Microsoft 365" {
        let has_m365_dkim = probed
            .iter()
            .any(|r| r.found && (r.selector == "selector1" || r.selector == "selector2"));
        if !has_m365_dkim {
            issues.push(Issue {
                code: "M365_MISSING_DKIM".to_owned(),
                severity: Severity::Warn,
                message: "Microsoft 365 standard DKIM selectors (selector1, selector2) were not found; enable custom domain DKIM in Defender/Exchange Online for DMARC alignment.".to_owned(),
            });
        }
    } else if detected_provider == "Google Workspace" {
        let has_google_default = probed.iter().any(|r| r.found && r.selector == "google");
        if !has_google_default {
            note = format!(
                "{DKIM_HONEST_NOTE} Note: Google Workspace allows custom selector prefixes."
            );
        }
    }

    DkimReport {
        note,
        probed,
        issues,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DkimTxtState {
    Active,
    Revoked,
    NonDkim,
}

fn classify_dkim_txt(record: &str) -> DkimTxtState {
    let mut saw_invalid_version = false;
    let mut saw_dkim_version = false;
    let mut saw_key_type = false;
    let mut saw_p = false;
    let mut has_non_empty_p = false;

    for segment in record.split(';') {
        let trimmed = segment.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((raw_key, raw_val)) = trimmed.split_once('=') else {
            continue;
        };
        let key = raw_key.trim().to_ascii_lowercase();
        let val = raw_val.trim();
        match key.as_str() {
            "v" => {
                if val.eq_ignore_ascii_case("dkim1") {
                    saw_dkim_version = true;
                } else {
                    saw_invalid_version = true;
                }
            }
            "k" => saw_key_type = true,
            "p" => {
                saw_p = true;
                // RFC 6376 §3.6.1: an empty `p=` tag explicitly marks a revoked key.
                if !val.is_empty() {
                    has_non_empty_p = true;
                }
            }
            _ => {}
        }
    }

    if saw_invalid_version {
        DkimTxtState::NonDkim
    } else if has_non_empty_p {
        DkimTxtState::Active
    } else if saw_p && (saw_dkim_version || saw_key_type) {
        DkimTxtState::Revoked
    } else {
        DkimTxtState::NonDkim
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::mock::MockDns;

    #[tokio::test]
    async fn m365_finds_selector_cnames_with_zero_issues() {
        let dns = MockDns::new()
            .with_cname(
                "selector1._domainkey.example.com",
                Some("selector1-example-com._domainkey.example.onmicrosoft.com"),
            )
            .with_txt(
                "selector1._domainkey.example.com",
                vec!["v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC"],
            )
            .with_cname(
                "selector2._domainkey.example.com",
                Some("selector2-example-com._domainkey.example.onmicrosoft.com"),
            )
            .with_txt(
                "selector2._domainkey.example.com",
                vec!["v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQD"],
            );

        let res = probe_dkim(&dns, "example.com", "Microsoft 365", true, &[]).await;
        assert!(res.issues.is_empty());
        let s1 = res
            .probed
            .iter()
            .find(|r| r.selector == "selector1")
            .unwrap();
        assert!(s1.found);
        assert_eq!(s1.record_type.as_deref(), Some("CNAME"));
        assert_eq!(
            s1.target.as_deref(),
            Some("selector1-example-com._domainkey.example.onmicrosoft.com")
        );
    }

    #[tokio::test]
    async fn m365_missing_standard_selectors_warns() {
        let dns = MockDns::new();
        let res = probe_dkim(&dns, "example.com", "Microsoft 365", true, &[]).await;
        assert!(
            res.issues
                .iter()
                .any(|i| i.code == "M365_MISSING_DKIM" && i.severity == Severity::Warn)
        );
    }

    #[tokio::test]
    async fn google_workspace_txt_found_and_custom_prefix_noted() {
        let dns_found = MockDns::new().with_txt(
            "google._domainkey.example.com",
            vec!["v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC"],
        );
        let res_found = probe_dkim(&dns_found, "example.com", "Google Workspace", true, &[]).await;
        assert!(res_found.issues.is_empty());
        let g = res_found
            .probed
            .iter()
            .find(|r| r.selector == "google")
            .unwrap();
        assert!(g.found);
        assert_eq!(g.record_type.as_deref(), Some("TXT"));
        assert!(g.target.is_none());

        let dns_custom = MockDns::new();
        let res_custom =
            probe_dkim(&dns_custom, "example.com", "Google Workspace", true, &[]).await;
        assert!(res_custom.issues.is_empty());
        assert!(res_custom.note.contains("custom selector prefixes"));
    }

    #[tokio::test]
    async fn ignores_non_dkim_txt_records() {
        let dns = MockDns::new()
            .with_txt(
                "default._domainkey.example.com",
                vec!["some random txt verification string"],
            )
            .with_txt(
                "s1._domainkey.example.com",
                vec!["help=1; http=example.com"],
            )
            .with_txt("s2._domainkey.example.com", vec!["v=DKIM1; k=rsa; p="]);
        let res = probe_dkim(&dns, "example.com", "Self-hosted / Other", true, &[]).await;
        for sel in ["default", "s1", "s2"] {
            let item = res.probed.iter().find(|r| r.selector == sel).unwrap();
            assert!(
                !item.found,
                "{sel} must not be treated as an active DKIM key"
            );
            assert!(item.record_type.is_none());
        }
        assert!(
            res.issues.iter().any(|i| {
                i.code == "DKIM_KEY_REVOKED"
                    && i.severity == Severity::Info
                    && i.message.contains("s2._domainkey.example.com")
            }),
            "expected DKIM_KEY_REVOKED for s2 in {:?}",
            res.issues
        );
        assert_eq!(res.issues.len(), 1);
    }

    #[tokio::test]
    async fn skips_probing_when_no_active_mx() {
        let dns = MockDns::new();
        let res = probe_dkim(&dns, "parked.test", "None (No MX)", false, &[]).await;
        assert_eq!(dns.query_count(), 0);
        assert!(res.probed.is_empty());
        assert!(res.issues.is_empty());
    }

    #[test]
    fn provider_selectors_cover_proton_fastmail_zoho_and_self_hosted() {
        let proton = selectors_for_provider("Proton Mail");
        assert!(proton.starts_with(&["protonmail", "protonmail2", "protonmail3"]));

        let fastmail = selectors_for_provider("Fastmail");
        assert!(fastmail.starts_with(&["fm1", "fm2", "fm3"]));

        let zoho = selectors_for_provider("Zoho Mail");
        assert!(zoho.starts_with(&["zmail", "zoho"]));

        let self_hosted = selectors_for_provider("Self-hosted / Other");
        assert!(self_hosted.contains(&"x"));
    }

    #[test]
    fn context_adds_spf_esp_selectors_without_duplicates() {
        let spf_domains = vec![
            "example.com".to_owned(),
            "servers.mcsv.net".to_owned(),
            "12345.hubspotemail.net".to_owned(),
            "klaviyomail.com".to_owned(),
            "spf.protection.outlook.com".to_owned(),
        ];

        let selectors = selectors_for_context("Mimecast", &spf_domains);
        for expected in [
            "k2",
            "k3",
            "hs1",
            "hs2",
            "kl",
            "kl2",
            "selector1",
            "selector2",
        ] {
            assert!(selectors.contains(&expected), "missing {expected}");
        }

        let unique: HashSet<&str> = selectors.iter().copied().collect();
        assert_eq!(unique.len(), selectors.len(), "selectors must be unique");
    }

    #[tokio::test]
    async fn probe_dkim_discovers_hubspot_selector_from_spf_context() {
        let dns = MockDns::new()
            .with_cname(
                "hs1._domainkey.example.com",
                Some("hs1-example-com.dkim.hubspotemail.net"),
            )
            .with_txt(
                "hs1._domainkey.example.com",
                vec!["v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC"],
            );
        let spf_domains = vec!["example.com".to_owned(), "1234.hubspotemail.net".to_owned()];

        let res = probe_dkim(&dns, "example.com", "Google Workspace", true, &spf_domains).await;
        let hs1 = res.probed.iter().find(|r| r.selector == "hs1").unwrap();
        assert!(hs1.found);
        assert_eq!(hs1.record_type.as_deref(), Some("CNAME"));
    }

    #[tokio::test]
    async fn wildcard_cname_without_dkim_txt_is_not_counted_as_found() {
        let dns = MockDns::new()
            .with_cname("s1._domainkey.example.com", Some("example.com"))
            .with_txt("s1._domainkey.example.com", vec!["v=spf1 -all"])
            .with_cname("s2._domainkey.example.com", Some("example.com"));

        let res = probe_dkim(&dns, "example.com", "Self-hosted / Other", true, &[]).await;
        for selector in ["s1", "s2"] {
            let item = res.probed.iter().find(|r| r.selector == selector).unwrap();
            assert!(!item.found, "{selector} should not be marked found");
            assert!(item.record_type.is_none());
        }
    }
}

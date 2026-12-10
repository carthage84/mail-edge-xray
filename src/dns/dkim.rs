//! Passive, concurrent DKIM selector prober (`<selector>._domainkey.<domain>`).

use futures_util::future::join_all;

use crate::dns::DnsLookup;
use crate::model::{DkimProbeResult, DkimReport, Issue, Severity};

/// Honest disclosure shown in the UI: DKIM selectors cannot be enumerated publicly via DNS.
pub const DKIM_HONEST_NOTE: &str = "DKIM selectors cannot be enumerated publicly via DNS — probed standard selectors for detected providers.";

/// Combined DKIM report and any provider-specific issues.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DkimAnalysis {
    pub report: DkimReport,
    pub issues: Vec<Issue>,
}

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
        _ => vec![
            "default",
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

/// Concurrently probes standard DKIM selectors for `domain` based on `detected_provider`.
pub async fn probe_dkim<D: DnsLookup + ?Sized>(
    dns: &D,
    domain: &str,
    detected_provider: &str,
    has_active_mx: bool,
) -> DkimAnalysis {
    if !has_active_mx {
        return DkimAnalysis {
            report: DkimReport {
                note: "Skipped DKIM selector probing because domain has no active MX records."
                    .to_owned(),
                probed: Vec::new(),
            },
            issues: Vec::new(),
        };
    }

    let domain_lower = domain.to_ascii_lowercase();
    let selectors = selectors_for_provider(detected_provider);

    let futures = selectors.into_iter().map(|selector| {
        let fqdn = format!("{selector}._domainkey.{domain_lower}");
        async move {
            let (cname_res, txt_res) = tokio::join!(dns.cname(&fqdn), dns.txt(&fqdn));

            if let Ok(Some(target)) = cname_res {
                return DkimProbeResult {
                    selector: selector.to_owned(),
                    found: true,
                    record_type: Some("CNAME".to_owned()),
                    target: Some(target),
                };
            }

            if let Ok(records) = txt_res
                && records.iter().any(|rec| looks_like_dkim_txt(rec))
            {
                return DkimProbeResult {
                    selector: selector.to_owned(),
                    found: true,
                    record_type: Some("TXT".to_owned()),
                    target: None,
                };
            }

            DkimProbeResult {
                selector: selector.to_owned(),
                found: false,
                record_type: None,
                target: None,
            }
        }
    });

    let probed = join_all(futures).await;
    let mut issues = Vec::new();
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

    DkimAnalysis {
        report: DkimReport { note, probed },
        issues,
    }
}

fn looks_like_dkim_txt(record: &str) -> bool {
    let lower = record.to_ascii_lowercase();
    lower.contains("v=dkim1") || lower.contains("p=")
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
            .with_cname(
                "selector2._domainkey.example.com",
                Some("selector2-example-com._domainkey.example.onmicrosoft.com"),
            );

        let res = probe_dkim(&dns, "example.com", "Microsoft 365", true).await;
        assert!(res.issues.is_empty());
        let s1 = res
            .report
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
        let res = probe_dkim(&dns, "example.com", "Microsoft 365", true).await;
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
        let res_found = probe_dkim(&dns_found, "example.com", "Google Workspace", true).await;
        assert!(res_found.issues.is_empty());
        let g = res_found
            .report
            .probed
            .iter()
            .find(|r| r.selector == "google")
            .unwrap();
        assert!(g.found);
        assert_eq!(g.record_type.as_deref(), Some("TXT"));
        assert!(g.target.is_none());

        let dns_custom = MockDns::new();
        let res_custom = probe_dkim(&dns_custom, "example.com", "Google Workspace", true).await;
        assert!(res_custom.issues.is_empty());
        assert!(res_custom.report.note.contains("custom selector prefixes"));
    }

    #[tokio::test]
    async fn ignores_non_dkim_txt_records() {
        let dns = MockDns::new().with_txt(
            "default._domainkey.example.com",
            vec!["some random txt verification string"],
        );
        let res = probe_dkim(&dns, "example.com", "Self-hosted / Other", true).await;
        let def = res
            .report
            .probed
            .iter()
            .find(|r| r.selector == "default")
            .unwrap();
        assert!(!def.found);
        assert!(def.record_type.is_none());
    }

    #[tokio::test]
    async fn skips_probing_when_no_active_mx() {
        let dns = MockDns::new();
        let res = probe_dkim(&dns, "parked.test", "None (No MX)", false).await;
        assert_eq!(dns.query_count(), 0);
        assert!(res.report.probed.is_empty());
        assert!(res.issues.is_empty());
    }
}

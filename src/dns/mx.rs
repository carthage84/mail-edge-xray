//! MX record lookup, provider fingerprinting, and RFC 7505 Null MX detection.

use crate::dns::{DnsError, DnsLookup};
use crate::model::MxRecord;

/// Result of MX record analysis for a domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MxAnalysis {
    pub records: Vec<MxRecord>,
    pub detected_provider: String,
    pub has_active_mx: bool,
    pub lookup_error: Option<String>,
}

/// Queries MX records for `domain` and fingerprints the mail provider.
pub async fn analyze_mx<D: DnsLookup + ?Sized>(dns: &D, domain: &str) -> MxAnalysis {
    let domain_lower = domain.to_ascii_lowercase();
    match dns.mx(&domain_lower).await {
        Ok(records) => {
            let has_active_mx = records.iter().any(|r| !r.host.is_empty() && r.host != ".");
            let detected_provider = detect_mail_provider(&records);
            MxAnalysis {
                records,
                detected_provider,
                has_active_mx,
                lookup_error: None,
            }
        }
        Err(DnsError::NxDomain | DnsError::NoData) => MxAnalysis {
            records: Vec::new(),
            detected_provider: "None (No MX)".to_owned(),
            has_active_mx: false,
            lookup_error: None,
        },
        Err(DnsError::LookupFailed(msg)) => MxAnalysis {
            records: Vec::new(),
            detected_provider: "Unknown (Lookup Failed)".to_owned(),
            has_active_mx: false,
            lookup_error: Some(msg),
        },
    }
}

/// Returns `true` when MX records follow RFC 7505 Null MX (`0 .`).
pub fn is_null_mx(records: &[MxRecord]) -> bool {
    !records.is_empty() && records.iter().all(|r| r.host.is_empty() || r.host == ".")
}

/// Identifies the mail provider from sorted MX hostnames.
pub fn detect_mail_provider(records: &[MxRecord]) -> String {
    if records.is_empty() {
        return "None (No MX)".to_owned();
    }
    if is_null_mx(records) {
        return "None (Null MX — RFC 7505)".to_owned();
    }

    const PROVIDERS: &[(&[&str], &str)] = &[
        (&["google.com", "googlemail.com"], "Google Workspace"),
        (&["mail.protection.outlook.com"], "Microsoft 365"),
        (&["protonmail.ch", "proton.me"], "Proton Mail"),
        (&["messagingengine.com"], "Fastmail"),
        (
            &[
                "zoho.com",
                "zoho.eu",
                "zohomail.com",
                "zohomail.eu",
                "zoho.in",
                "zoho.com.au",
            ],
            "Zoho Mail",
        ),
        (&["mimecast.com", "mimecast-offshore.com"], "Mimecast"),
        (&["pphosted.com", "ppe-hosted.com"], "Proofpoint"),
        (&["mx.cloudflare.net"], "Cloudflare Email Routing"),
    ];

    for record in records {
        let host = record.host.trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() {
            continue;
        }
        for (suffixes, name) in PROVIDERS {
            if suffixes
                .iter()
                .any(|suffix| host == *suffix || host.ends_with(&format!(".{suffix}")))
            {
                return (*name).to_owned();
            }
        }
    }

    "Self-hosted / Other".to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::mock::MockDns;

    fn mx(priority: u16, host: &str) -> MxRecord {
        MxRecord {
            priority,
            host: host.to_owned(),
        }
    }

    #[test]
    fn detects_known_providers_and_null_mx() {
        assert_eq!(detect_mail_provider(&[]), "None (No MX)");
        assert_eq!(
            detect_mail_provider(&[mx(0, "")]),
            "None (Null MX — RFC 7505)"
        );
        assert_eq!(
            detect_mail_provider(&[mx(1, "aspmx.l.google.com")]),
            "Google Workspace"
        );
        assert_eq!(
            detect_mail_provider(&[mx(10, "alt1.aspmx.l.googlemail.com")]),
            "Google Workspace"
        );
        assert_eq!(
            detect_mail_provider(&[mx(0, "acme-com.mail.protection.outlook.com")]),
            "Microsoft 365"
        );
        assert_eq!(
            detect_mail_provider(&[mx(10, "mail.protonmail.ch")]),
            "Proton Mail"
        );
        assert_eq!(
            detect_mail_provider(&[mx(10, "in1-smtp.messagingengine.com")]),
            "Fastmail"
        );
        assert_eq!(detect_mail_provider(&[mx(10, "mx.zoho.eu")]), "Zoho Mail");
        assert_eq!(
            detect_mail_provider(&[mx(10, "eu-smtp-inbound-1.mimecast.com")]),
            "Mimecast"
        );
        assert_eq!(
            detect_mail_provider(&[mx(10, "mxa-00123401.gslb.pphosted.com")]),
            "Proofpoint"
        );
        assert_eq!(
            detect_mail_provider(&[mx(10, "route1.mx.cloudflare.net")]),
            "Cloudflare Email Routing"
        );
        assert_eq!(
            detect_mail_provider(&[mx(10, "mail.example.org")]),
            "Self-hosted / Other"
        );
    }

    #[tokio::test]
    async fn analyze_mx_handles_active_empty_null_and_error() {
        let active_dns = MockDns::new().with_mx(
            "example.com",
            vec![
                mx(1, "aspmx.l.google.com"),
                mx(5, "alt1.aspmx.l.google.com"),
            ],
        );
        let active = analyze_mx(&active_dns, "Example.COM").await;
        assert!(active.has_active_mx);
        assert_eq!(active.detected_provider, "Google Workspace");
        assert_eq!(active.records.len(), 2);
        assert!(active.lookup_error.is_none());

        let empty_dns = MockDns::new().with_mx_err("parked.test", DnsError::NoData);
        let empty = analyze_mx(&empty_dns, "parked.test").await;
        assert!(!empty.has_active_mx);
        assert_eq!(empty.detected_provider, "None (No MX)");
        assert!(empty.lookup_error.is_none());

        let null_dns = MockDns::new().with_mx("nullmx.test", vec![mx(0, "")]);
        let null_mx = analyze_mx(&null_dns, "nullmx.test").await;
        assert!(!null_mx.has_active_mx);
        assert_eq!(null_mx.detected_provider, "None (Null MX — RFC 7505)");

        let err_dns =
            MockDns::new().with_mx_err("broken.test", DnsError::LookupFailed("timeout".into()));
        let err = analyze_mx(&err_dns, "broken.test").await;
        assert!(!err.has_active_mx);
        assert_eq!(err.detected_provider, "Unknown (Lookup Failed)");
        assert_eq!(err.lookup_error.as_deref(), Some("timeout"));
    }
}

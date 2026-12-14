//! JSON API contract models for `GET /api/scan` and CLI output.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Severity level for findings and fix recommendations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warn,
    Info,
    Pass,
}

/// Overall domain grade.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Grade {
    A,
    B,
    C,
    D,
    F,
}

/// Individual finding reported by DNS or HTTP auditors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Issue {
    pub code: String,
    pub severity: Severity,
    pub message: String,
}

/// Aggregated scan score.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Score {
    pub grade: Grade,
    pub errors: usize,
    pub warnings: usize,
    pub passed: usize,
}

/// Top-level scan report returned by `/api/scan` and CLI JSON output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanReport {
    pub domain: String,
    pub scanned_at: DateTime<Utc>,
    pub cached: bool,
    pub duration_ms: u64,
    pub score: Score,
    pub dns: DnsReport,
    pub http: HttpReport,
    pub fixes: Vec<Fix>,
}

/// DNS and email authentication section of the report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsReport {
    pub mx: Vec<MxRecord>,
    pub detected_mail_provider: String,
    pub spf: SpfReport,
    pub dmarc: DmarcReport,
    pub dkim: DkimReport,
    pub caa: CaaReport,
    pub mta_sts: MtaStsReport,
    #[serde(default)]
    pub issues: Vec<Issue>,
}

/// CAA (Certificate Authority Authorization) audit report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaaReport {
    pub found: bool,
    pub records: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inherited_from: Option<String>,
    pub issues: Vec<Issue>,
}

/// Passive MTA-STS (`_mta-sts`) and SMTP TLS-RPT (`_smtp._tls`) report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MtaStsReport {
    pub found: bool,
    pub id: Option<String>,
    pub raw: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_mode: Option<String>,
    pub tls_rpt_found: bool,
    pub tls_rpt_raw: Option<String>,
    pub issues: Vec<Issue>,
}

/// Single MX record entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MxRecord {
    pub priority: u16,
    pub host: String,
}

/// Recursive SPF analysis report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpfReport {
    pub records_found: usize,
    pub raw: Option<String>,
    pub total_lookups: usize,
    pub void_lookups: usize,
    pub all_qualifier: Option<String>,
    pub tree: Option<SpfNode>,
    pub issues: Vec<Issue>,
}

/// Node in the recursive SPF evaluation tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpfNode {
    pub domain: String,
    pub raw: Option<String>,
    pub mechanisms: Vec<SpfMechanism>,
    pub children: Vec<SpfNode>,
    pub lookup_cost: usize,
    pub issues: Vec<Issue>,
}

/// Parsed SPF mechanism or modifier within a node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SpfMechanism {
    pub raw: String,
    #[serde(rename = "type")]
    pub mech_type: String,
    pub cost: usize,
    pub unreachable: bool,
}

/// DMARC record analysis report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DmarcReport {
    pub found: bool,
    pub records_found: usize,
    pub raw: Option<String>,
    pub tags: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inherited_from: Option<String>,
    pub issues: Vec<Issue>,
}

/// Passive DKIM selector probe report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DkimReport {
    pub note: String,
    pub probed: Vec<DkimProbeResult>,
    #[serde(default)]
    pub issues: Vec<Issue>,
}

/// Result of probing a single DKIM selector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DkimProbeResult {
    pub selector: String,
    pub found: bool,
    #[serde(rename = "type")]
    pub record_type: Option<String>,
    pub target: Option<String>,
}

/// HTTP edge, TLS, security headers, and cache audit report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpReport {
    pub redirect_chain: Vec<RedirectHop>,
    pub www_status: Option<u16>,
    pub tls: Option<TlsInfo>,
    pub server_headers: ServerHeaders,
    pub security_headers: SecurityHeaders,
    pub cache: CacheInfo,
    pub origin_leak_warning: Option<String>,
    pub issues: Vec<Issue>,
}

/// Single HTTP redirect or terminal response hop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RedirectHop {
    pub url: String,
    pub status: u16,
    pub location: Option<String>,
}

/// TLS certificate and handshake metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TlsInfo {
    pub valid: bool,
    pub days_remaining: Option<i64>,
    pub issuer: Option<String>,
    pub san_matches: bool,
    pub protocol: Option<String>,
    pub tls_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_error: Option<String>,
}

/// Server banner headers that may leak software versions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerHeaders {
    pub server: Option<String>,
    pub x_powered_by: Option<String>,
}

/// Core HTTP security headers audit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityHeaders {
    pub hsts: HeaderCheck,
    pub nosniff: HeaderCheck,
    pub frame_protection: HeaderCheck,
    pub referrer_policy: HeaderCheck,
    pub permissions_policy: HeaderCheck,
}

/// Presence and raw value of a security header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeaderCheck {
    pub present: bool,
    pub value: Option<String>,
}

/// HTTP edge caching indicators.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CacheInfo {
    pub cache_control: Option<String>,
    pub cf_cache_status: Option<String>,
    pub detected_cdn: Option<String>,
    pub x_cache: Option<String>,
    pub sets_cookie_on_home: bool,
}

/// Minimal copy-pasteable fix recommendation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Fix {
    pub category: String,
    pub severity: Severity,
    pub title: String,
    pub snippet: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn serializes_to_expected_camel_case_contract() {
        let report = ScanReport {
            domain: "example.com".to_owned(),
            scanned_at: Utc.with_ymd_and_hms(2026, 12, 10, 15, 30, 0).unwrap(),
            cached: false,
            duration_ms: 420,
            score: Score {
                grade: Grade::B,
                errors: 1,
                warnings: 2,
                passed: 9,
            },
            dns: DnsReport {
                mx: vec![MxRecord {
                    priority: 1,
                    host: "aspmx.l.google.com".to_owned(),
                }],
                detected_mail_provider: "Google Workspace".to_owned(),
                spf: SpfReport {
                    records_found: 1,
                    raw: Some("v=spf1 include:_spf.google.com ~all".to_owned()),
                    total_lookups: 4,
                    void_lookups: 0,
                    all_qualifier: Some("~all".to_owned()),
                    tree: Some(SpfNode {
                        domain: "example.com".to_owned(),
                        raw: Some("v=spf1 include:_spf.google.com ~all".to_owned()),
                        mechanisms: vec![SpfMechanism {
                            raw: "include:_spf.google.com".to_owned(),
                            mech_type: "include".to_owned(),
                            cost: 1,
                            unreachable: false,
                        }],
                        children: vec![],
                        lookup_cost: 4,
                        issues: vec![],
                    }),
                    issues: vec![],
                },
                dmarc: DmarcReport {
                    found: true,
                    records_found: 1,
                    raw: Some("v=DMARC1; p=quarantine".to_owned()),
                    tags: BTreeMap::from([("p".to_owned(), "quarantine".to_owned())]),
                    inherited_from: None,
                    issues: vec![],
                },
                dkim: DkimReport {
                    note: "Probed standard selectors only.".to_owned(),
                    probed: vec![DkimProbeResult {
                        selector: "google".to_owned(),
                        found: true,
                        record_type: Some("TXT".to_owned()),
                        target: None,
                    }],
                    issues: vec![],
                },
                caa: CaaReport {
                    found: true,
                    records: vec!["0 issue \"letsencrypt.org\"".to_owned()],
                    inherited_from: None,
                    issues: vec![],
                },
                mta_sts: MtaStsReport {
                    found: true,
                    id: Some("20261210".to_owned()),
                    raw: Some("v=STSv1; id=20261210".to_owned()),
                    policy_mode: Some("enforce".to_owned()),
                    tls_rpt_found: true,
                    tls_rpt_raw: Some("v=TLSRPTv1; rua=mailto:tlsrpt@example.com".to_owned()),
                    issues: vec![],
                },
                issues: vec![],
            },
            http: HttpReport {
                redirect_chain: vec![RedirectHop {
                    url: "http://example.com/".to_owned(),
                    status: 301,
                    location: Some("https://example.com/".to_owned()),
                }],
                www_status: Some(200),
                tls: Some(TlsInfo {
                    valid: true,
                    days_remaining: Some(86),
                    issuer: Some("Let's Encrypt".to_owned()),
                    san_matches: true,
                    protocol: Some("h2".to_owned()),
                    tls_version: Some("TLSv1.3".to_owned()),
                    verify_error: None,
                }),
                server_headers: ServerHeaders {
                    server: Some("nginx".to_owned()),
                    x_powered_by: None,
                },
                security_headers: SecurityHeaders {
                    hsts: HeaderCheck {
                        present: true,
                        value: Some("max-age=31536000".to_owned()),
                    },
                    nosniff: HeaderCheck {
                        present: true,
                        value: Some("nosniff".to_owned()),
                    },
                    frame_protection: HeaderCheck {
                        present: true,
                        value: Some("SAMEORIGIN".to_owned()),
                    },
                    referrer_policy: HeaderCheck {
                        present: true,
                        value: Some("strict-origin-when-cross-origin".to_owned()),
                    },
                    permissions_policy: HeaderCheck {
                        present: false,
                        value: None,
                    },
                },
                cache: CacheInfo {
                    cache_control: None,
                    cf_cache_status: None,
                    detected_cdn: Some("Cloudflare".to_owned()),
                    x_cache: None,
                    sets_cookie_on_home: false,
                },
                origin_leak_warning: None,
                issues: vec![Issue {
                    code: "MISSING_PERMISSIONS_POLICY".to_owned(),
                    severity: Severity::Warn,
                    message: "Missing Permissions-Policy header".to_owned(),
                }],
            },
            fixes: vec![Fix {
                category: "http".to_owned(),
                severity: Severity::Warn,
                title: "Add Permissions-Policy".to_owned(),
                snippet: "add_header Permissions-Policy \"camera=()\" always;".to_owned(),
            }],
        };

        let json = serde_json::to_value(&report).expect("serialize ScanReport");
        assert!(json.get("scannedAt").is_some());
        assert!(json.get("durationMs").is_some());
        assert!(json["dns"].get("detectedMailProvider").is_some());
        assert!(json["dns"]["spf"].get("totalLookups").is_some());
        assert!(json["dns"]["spf"].get("voidLookups").is_some());
        assert!(json["dns"]["spf"].get("allQualifier").is_some());
        assert_eq!(
            json["dns"]["spf"]["tree"]["mechanisms"][0]["type"],
            "include"
        );
        assert_eq!(json["dns"]["dkim"]["probed"][0]["type"], "TXT");
        assert!(json["dns"].get("caa").is_some());
        assert!(json["dns"].get("mtaSts").is_some());
        assert!(json["dns"]["mtaSts"].get("tlsRptFound").is_some());
        assert!(json["dns"]["mtaSts"].get("tlsRptRaw").is_some());
        assert!(json["http"].get("redirectChain").is_some());
        assert!(json["http"]["serverHeaders"].get("xPoweredBy").is_some());
        assert!(
            json["http"]["securityHeaders"]
                .get("referrerPolicy")
                .is_some()
        );
        assert!(
            json["http"]["securityHeaders"]
                .get("permissionsPolicy")
                .is_some()
        );
        assert!(json["http"]["tls"].get("tlsVersion").is_some());
        assert!(json["http"]["cache"].get("cfCacheStatus").is_some());
        assert!(json["http"]["cache"].get("detectedCdn").is_some());
        assert!(json["http"]["cache"].get("xCache").is_some());
        assert!(json["http"]["cache"].get("setsCookieOnHome").is_some());
        assert!(json["http"].get("originLeakWarning").is_some());
        assert_eq!(json["fixes"][0]["severity"], "warn");
    }
}

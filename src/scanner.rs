//! Concurrent scan orchestrator combining DNS, email auth, HTTP edge, TLS, and scoring.

use std::sync::Arc;
use std::time::{Duration, Instant};

use chrono::Utc;
use thiserror::Error;

use crate::cache::{InFlightSlot, PermitError, ScanCache};
use crate::config::AppConfig;
use crate::dns::DnsLookup;
use crate::dns::dkim::probe_dkim;
use crate::dns::dmarc::analyze_dmarc;
use crate::dns::mx::analyze_mx;
use crate::dns::spf::{analyze_spf, collect_spf_domains};
use crate::dns::transport::{analyze_caa, analyze_mta_sts};
use crate::domain::{DomainError, validate_domain};
use crate::fixes::{calculate_score, generate_fixes};
use crate::http_probe::probe_http;
use crate::model::{DnsReport, Issue, ScanReport, Severity};

/// Errors returned by `Scanner`.
#[derive(Debug, Error)]
pub enum ScanError {
    #[error("{0}")]
    InvalidDomain(#[from] DomainError),

    #[error("scan timed out after {0}s")]
    TimedOut(u64),

    #[error("scanner is busy; all concurrent scan slots are in use")]
    Busy,

    #[error("scan concurrency limiter closed")]
    ConcurrencyClosed,
}

/// Concurrent domain scanner backed by a `DnsLookup` implementation and `ScanCache`.
pub struct Scanner<D: DnsLookup> {
    dns: Arc<D>,
    config: AppConfig,
    cache: Arc<ScanCache>,
}

impl<D: DnsLookup> Scanner<D> {
    /// Creates a new `Scanner` with an internal `ScanCache` sized from `config`.
    pub fn new(dns: Arc<D>, config: AppConfig) -> Self {
        let cache = Arc::new(ScanCache::new(
            config.cache_max_entries,
            Duration::from_secs(config.cache_ttl_secs),
            config.max_concurrent_scans,
        ));
        Self { dns, config, cache }
    }

    /// Returns a reference to the scan cache.
    pub fn cache(&self) -> &Arc<ScanCache> {
        &self.cache
    }

    /// Returns a reference to the runtime configuration.
    pub fn config(&self) -> &AppConfig {
        &self.config
    }

    /// Scans `raw_domain`, returning a cached report when available or coalescing concurrent scans.
    pub async fn scan(&self, raw_domain: &str) -> Result<ScanReport, ScanError> {
        let domain = validate_domain(raw_domain)?;
        if let Some(cached) = self.cache.get(domain.as_str()) {
            return Ok(cached);
        }

        let domain_str = domain.into_inner();
        match self.cache.begin_or_join(&domain_str) {
            InFlightSlot::Leader(guard) => {
                // Re-check cache after claiming leadership in case a previous scan just finished.
                if let Some(cached) = self.cache.get(&domain_str) {
                    guard.finish(Ok(cached.clone()));
                    return Ok(cached);
                }
                let res = self.run_scan(domain_str).await;
                match &res {
                    Ok(report) => guard.finish(Ok(report.clone())),
                    Err(err) => guard.finish(Err(err.to_string())),
                }
                res
            }
            InFlightSlot::Follower(mut rx) => {
                let wait = Duration::from_secs(self.config.scan_timeout_secs.saturating_add(2));
                match tokio::time::timeout(wait, rx.recv()).await {
                    Ok(Ok(Ok(mut report))) => {
                        report.cached = true;
                        Ok(report)
                    }
                    Ok(Ok(Err(_))) | Ok(Err(_)) => {
                        if let Some(cached) = self.cache.get(&domain_str) {
                            return Ok(cached);
                        }
                        self.run_scan(domain_str).await
                    }
                    Err(_) => Err(ScanError::TimedOut(self.config.scan_timeout_secs)),
                }
            }
        }
    }

    /// Scans `raw_domain` bypassing cache lookup (still populates cache with the fresh result).
    pub async fn scan_uncached(&self, raw_domain: &str) -> Result<ScanReport, ScanError> {
        let domain = validate_domain(raw_domain)?;
        self.run_scan(domain.into_inner()).await
    }

    async fn run_scan(&self, domain: String) -> Result<ScanReport, ScanError> {
        let _permit = self
            .cache
            .acquire_permit_timeout(Duration::from_secs(2))
            .await
            .map_err(|e| match e {
                PermitError::TimedOut => ScanError::Busy,
                PermitError::Closed => ScanError::ConcurrencyClosed,
            })?;

        let timeout_secs = self.config.scan_timeout_secs;
        let report = tokio::time::timeout(
            Duration::from_secs(timeout_secs),
            self.execute_pipeline(domain.clone()),
        )
        .await
        .map_err(|_| ScanError::TimedOut(timeout_secs))?;

        self.cache.insert(&domain, report.clone());
        Ok(report)
    }

    async fn execute_pipeline(&self, domain: String) -> ScanReport {
        let started = Instant::now();
        let dns = self.dns.as_ref();

        // Wave 1: MX records and CAA in parallel.
        let (mx_analysis, caa_report) =
            tokio::join!(analyze_mx(dns, &domain), analyze_caa(dns, &domain));

        // Wave 2: SPF tree, DMARC, and MTA-STS/TLS-RPT in parallel.
        let (spf_report, dmarc_report, mta_sts_report) = tokio::join!(
            analyze_spf(dns, &domain, &mx_analysis.records),
            analyze_dmarc(dns, &domain, mx_analysis.has_active_mx),
            analyze_mta_sts(dns, &domain, mx_analysis.has_active_mx, &self.config),
        );

        // Wave 3: Context-aware DKIM probe + SSRF-safe HTTP/TLS probe in parallel.
        let spf_domains = collect_spf_domains(&spf_report);
        let (dkim_report, http_report) = tokio::join!(
            probe_dkim(
                dns,
                &domain,
                &mx_analysis.detected_provider,
                mx_analysis.has_active_mx,
                &spf_domains,
            ),
            probe_http(dns, &domain, &self.config, &spf_report),
        );

        let mut dns_issues = Vec::new();
        if let Some(mx_err) = mx_analysis.lookup_error {
            dns_issues.push(Issue {
                code: "MX_LOOKUP_FAILED".to_owned(),
                severity: Severity::Warn,
                message: format!("Failed to query MX records for {domain}: {mx_err}"),
            });
        }

        let dns_report = DnsReport {
            mx: mx_analysis.records,
            detected_mail_provider: mx_analysis.detected_provider,
            spf: spf_report,
            dmarc: dmarc_report,
            dkim: dkim_report,
            caa: caa_report,
            mta_sts: mta_sts_report,
            issues: dns_issues,
        };

        let score = calculate_score(&dns_report, &http_report, &[]);
        let fixes = generate_fixes(&domain, &dns_report, &http_report, &[]);

        ScanReport {
            domain,
            scanned_at: Utc::now(),
            cached: false,
            duration_ms: started.elapsed().as_millis() as u64,
            score,
            dns: dns_report,
            http: http_report,
            fixes,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::DnsError;
    use crate::dns::mock::MockDns;
    use crate::model::MxRecord;

    #[tokio::test]
    async fn scanner_runs_full_pipeline_and_caches_subsequent_calls() {
        let dns = Arc::new(
            MockDns::new()
                .with_mx(
                    "example.com",
                    vec![MxRecord {
                        priority: 1,
                        host: "aspmx.l.google.com".to_owned(),
                    }],
                )
                .with_txt("example.com", vec!["v=spf1 include:_spf.google.com ~all"])
                .with_txt("_spf.google.com", vec!["v=spf1 ip4:35.190.247.0/24 ~all"])
                .with_txt(
                    "_dmarc.example.com",
                    vec!["v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com"],
                )
                .with_txt(
                    "google._domainkey.example.com",
                    vec!["v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC"],
                )
                .with_caa("example.com", vec!["0 issue \"letsencrypt.org\""])
                .with_ips_err("example.com", DnsError::NoData),
        );

        let scanner = Scanner::new(dns.clone(), AppConfig::default());
        let first = scanner.scan("Example.COM").await.expect("first scan");
        assert_eq!(first.domain, "example.com");
        assert!(!first.cached);
        assert_eq!(first.dns.detected_mail_provider, "Google Workspace");
        assert_eq!(first.dns.spf.total_lookups, 1);
        assert!(first.dns.dmarc.found);
        assert!(first.dns.caa.found);

        let queries_after_first = dns.query_count();
        let second = scanner.scan("example.com").await.expect("cached scan");
        assert!(second.cached);
        assert_eq!(dns.query_count(), queries_after_first);
    }

    #[tokio::test]
    async fn scanner_rejects_invalid_domains_before_dns_queries() {
        let dns = Arc::new(MockDns::new());
        let scanner = Scanner::new(dns.clone(), AppConfig::default());
        let err = scanner.scan("http://127.0.0.1/").await.unwrap_err();
        assert!(matches!(err, ScanError::InvalidDomain(_)));
        assert_eq!(dns.query_count(), 0);
    }

    #[tokio::test]
    async fn scanner_persists_dkim_and_mx_issues_in_report() {
        let m365_dns = Arc::new(
            MockDns::new()
                .with_mx(
                    "m365-test.com",
                    vec![MxRecord {
                        priority: 0,
                        host: "m365-example.mail.protection.outlook.com".to_owned(),
                    }],
                )
                .with_txt(
                    "m365-test.com",
                    vec!["v=spf1 include:spf.protection.outlook.com -all"],
                )
                .with_txt("spf.protection.outlook.com", vec!["v=spf1 ~all"])
                .with_txt(
                    "_dmarc.m365-test.com",
                    vec!["v=DMARC1; p=reject; rua=mailto:dmarc@m365-test.com"],
                )
                .with_caa("m365-test.com", vec!["0 issue \"letsencrypt.org\""])
                .with_ips_err("m365-test.com", DnsError::NoData),
        );

        let m365_scanner = Scanner::new(m365_dns, AppConfig::default());
        let report = m365_scanner.scan("m365-test.com").await.expect("m365 scan");
        assert!(
            report
                .dns
                .dkim
                .issues
                .iter()
                .any(|i| i.code == "M365_MISSING_DKIM" && i.severity == Severity::Warn)
        );
        assert!(report.fixes.iter().any(|f| f.category == "dkim"));
        assert!(report.score.warnings >= 1);

        let mx_err_dns = Arc::new(
            MockDns::new()
                .with_mx_err(
                    "mxerr-test.com",
                    DnsError::LookupFailed("timeout".to_owned()),
                )
                .with_ips_err("mxerr-test.com", DnsError::NoData),
        );
        let mx_err_scanner = Scanner::new(mx_err_dns, AppConfig::default());
        let err_report = mx_err_scanner
            .scan("mxerr-test.com")
            .await
            .expect("mx err scan");
        assert!(
            err_report
                .dns
                .issues
                .iter()
                .any(|i| i.code == "MX_LOOKUP_FAILED" && i.severity == Severity::Warn)
        );
        assert!(err_report.score.warnings >= 1);
    }
}

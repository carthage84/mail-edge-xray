//! Command-line interface for single-domain, batch, and server modes.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand, ValueEnum};
use futures_util::stream::{self, StreamExt};

use crate::config::AppConfig;
use crate::dns::HickoryDns;
use crate::model::{ScanReport, Severity};
use crate::scanner::Scanner;

/// Mail & Edge X-Ray CLI.
#[derive(Debug, Parser)]
#[command(
    name = "mail-edge-xray",
    version,
    about = "Passive DNS/SPF lookup graph, email authentication, and HTTP security & cache auditor"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,
}

/// Available CLI subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Start the HTTP web UI and `/api/scan` server.
    Serve,

    /// Scan a single domain.
    Scan {
        /// Target domain name (e.g. badtrip.software).
        domain: String,

        /// Output format.
        #[arg(long, value_enum, default_value_t = OutputFormat::Summary)]
        format: OutputFormat,

        /// Bypass the in-memory cache.
        #[arg(long)]
        no_cache: bool,
    },

    /// Scan a list of domains from a file (one per line, `#` comments allowed).
    Batch {
        /// Path to the domain list file.
        file: PathBuf,

        /// Output format (`summary` prints a compact table, `json` prints NDJSON).
        #[arg(long, value_enum, default_value_t = OutputFormat::Summary)]
        format: OutputFormat,

        /// Maximum concurrent domain scans in batch mode.
        #[arg(long, default_value_t = 4)]
        concurrency: usize,
    },
}

/// Output format for CLI scan results.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    Summary,
    Json,
    Markdown,
}

/// Parses a batch domain file, trimming lines, skipping blanks/`#` comments, and deduplicating.
pub fn parse_batch_domains(content: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut domains = Vec::new();

    for line in content.lines() {
        let trimmed = line.trim_start_matches('\u{feff}').trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if seen.insert(lower.clone()) {
            domains.push(lower);
        }
    }

    domains
}

/// Formats a compact one-line summary suitable for CLI tables and batch prospecting.
pub fn format_summary_line(report: &ScanReport) -> String {
    let dmarc_p = if report.dns.dmarc.inherited_from.is_some() {
        report
            .dns
            .dmarc
            .tags
            .get("sp")
            .filter(|v| !v.trim().is_empty())
            .or_else(|| report.dns.dmarc.tags.get("p"))
    } else {
        report.dns.dmarc.tags.get("p")
    }
    .map(String::as_str)
    .unwrap_or("none/missing");
    let tls_days = report
        .http
        .tls
        .as_ref()
        .and_then(|t| t.days_remaining)
        .map(|d| format!("{d}d"))
        .unwrap_or_else(|| "-".to_owned());
    let cdn = report.http.cache.detected_cdn.as_deref().unwrap_or("-");

    format!(
        "{:<28} [{:?}] err={} warn={} | SPF {}/10 | DMARC p={} | MX={} | TLS={} | CDN={} | {}ms",
        report.domain,
        report.score.grade,
        report.score.errors,
        report.score.warnings,
        report.dns.spf.total_lookups,
        dmarc_p,
        report.dns.detected_mail_provider,
        tls_days,
        cdn,
        report.duration_ms
    )
}

/// Formats a full Markdown report with Email Auth, HTTP & Edge, and Minimal Fix Patch sections.
pub fn format_markdown(report: &ScanReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "# Mail & Edge X-Ray: `{}` (Grade {:?})\n\n",
        report.domain, report.score.grade
    ));
    out.push_str(&format!(
        "- **Scanned at:** `{}` ({} ms)\n",
        report.scanned_at.to_rfc3339(),
        report.duration_ms
    ));
    out.push_str(&format!(
        "- **Score:** {} errors, {} warnings, {} passed\n\n",
        report.score.errors, report.score.warnings, report.score.passed
    ));

    out.push_str("## Email Authentication\n\n");
    out.push_str(&format!(
        "- **Mail Provider:** {}\n",
        report.dns.detected_mail_provider
    ));
    out.push_str(&format!(
        "- **SPF:** `{}` (lookups: `{}/10`, void: `{}/2`)\n",
        report.dns.spf.raw.as_deref().unwrap_or("missing"),
        report.dns.spf.total_lookups,
        report.dns.spf.void_lookups
    ));
    let dmarc_inherited = report
        .dns
        .dmarc
        .inherited_from
        .as_deref()
        .map(|org| format!(" (inherited from `{org}`)"))
        .unwrap_or_default();
    out.push_str(&format!(
        "- **DMARC:** `{}`{dmarc_inherited}\n",
        report.dns.dmarc.raw.as_deref().unwrap_or("missing")
    ));
    let found_dkim: Vec<&str> = report
        .dns
        .dkim
        .probed
        .iter()
        .filter(|d| d.found)
        .map(|d| d.selector.as_str())
        .collect();
    out.push_str(&format!(
        "- **DKIM (probed):** {}\n",
        if found_dkim.is_empty() {
            "none of standard selectors found".to_owned()
        } else {
            found_dkim.join(", ")
        }
    ));
    let caa_inherited = report
        .dns
        .caa
        .inherited_from
        .as_deref()
        .map(|org| format!(" (inherited from `{org}`)"))
        .unwrap_or_default();
    out.push_str(&format!(
        "- **CAA:** {}{caa_inherited}\n",
        if report.dns.caa.found {
            report.dns.caa.records.join("; ")
        } else {
            "none".to_owned()
        }
    ));
    let sts_label = if report.dns.mta_sts.found {
        match report.dns.mta_sts.policy_mode.as_deref() {
            Some(mode) => format!("yes ({mode})"),
            None => "TXT only".to_owned(),
        }
    } else {
        "no".to_owned()
    };
    out.push_str(&format!(
        "- **MTA-STS / TLS-RPT:** {sts_label} / {}\n\n",
        if report.dns.mta_sts.tls_rpt_found {
            "yes"
        } else {
            "no"
        }
    ));

    out.push_str("## HTTP Edge & Security\n\n");
    if let Some(tls) = &report.http.tls {
        out.push_str(&format!(
            "- **TLS:** valid={}, daysRemaining={:?}, version={}, proto={}, issuer={}\n",
            tls.valid,
            tls.days_remaining,
            tls.tls_version.as_deref().unwrap_or("-"),
            tls.protocol.as_deref().unwrap_or("-"),
            tls.issuer.as_deref().unwrap_or("-"),
        ));
    }
    if let Some(cdn) = &report.http.cache.detected_cdn {
        out.push_str(&format!("- **Edge / CDN:** {cdn}\n"));
    }
    if let Some(leak) = &report.http.origin_leak_warning {
        out.push_str(&format!("- **Origin Risk:** {leak}\n"));
    }

    let all_issues: Vec<_> = report
        .dns
        .issues
        .iter()
        .chain(report.dns.spf.issues.iter())
        .chain(report.dns.dmarc.issues.iter())
        .chain(report.dns.dkim.issues.iter())
        .chain(report.dns.caa.issues.iter())
        .chain(report.dns.mta_sts.issues.iter())
        .chain(report.http.issues.iter())
        .collect();

    if !all_issues.is_empty() {
        out.push_str("\n## Findings\n\n");
        for issue in all_issues {
            let label = match issue.severity {
                Severity::Error => "ERROR",
                Severity::Warn => "WARN",
                Severity::Info => "INFO",
                Severity::Pass => "PASS",
            };
            out.push_str(&format!(
                "- **[{label}] `{}`:** {}\n",
                issue.code, issue.message
            ));
        }
    }

    if !report.fixes.is_empty() {
        out.push_str("\n## Minimal Fix Patch\n\n");
        for fix in &report.fixes {
            out.push_str(&format!(
                "### [{}] {}\n```text\n{}\n```\n\n",
                fix.category.to_uppercase(),
                fix.title,
                fix.snippet
            ));
        }
    }

    out
}

/// Executes the parsed CLI command.
pub async fn run_cli(cli: Cli, config: AppConfig) -> Result<(), String> {
    let command = cli.command.unwrap_or(Command::Serve);
    match command {
        Command::Serve => crate::server::serve(config).await,
        Command::Scan {
            domain,
            format,
            no_cache,
        } => {
            let dns = HickoryDns::new(
                &config.dns_servers,
                Duration::from_secs(config.request_timeout_secs),
            )?;
            let scanner = Scanner::new(Arc::new(dns), config);
            let report = if no_cache {
                scanner.scan_uncached(&domain).await
            } else {
                scanner.scan(&domain).await
            }
            .map_err(|e| e.to_string())?;

            print_report(&report, format)?;
            Ok(())
        }
        Command::Batch {
            file,
            format,
            concurrency,
        } => {
            let content = std::fs::read_to_string(&file)
                .map_err(|e| format!("failed to read '{}': {e}", file.display()))?;
            let domains = parse_batch_domains(&content);
            if domains.is_empty() {
                return Err("batch file contains no domains".to_owned());
            }

            let dns = HickoryDns::new(
                &config.dns_servers,
                Duration::from_secs(config.request_timeout_secs),
            )?;
            let scanner = Arc::new(Scanner::new(Arc::new(dns), config));
            let limit = concurrency.max(1);

            let mut results = stream::iter(domains.into_iter().map(|domain| {
                let scanner = scanner.clone();
                async move {
                    let res = scanner.scan(&domain).await;
                    (domain, res)
                }
            }))
            .buffer_unordered(limit);

            while let Some((domain, res)) = results.next().await {
                match res {
                    Ok(report) => print_report(&report, format)?,
                    Err(err) => eprintln!("{domain:<28} [ERR] {err}"),
                }
            }
            Ok(())
        }
    }
}

fn print_report(report: &ScanReport, format: OutputFormat) -> Result<(), String> {
    match format {
        OutputFormat::Summary => println!("{}", format_summary_line(report)),
        OutputFormat::Json => {
            let json = serde_json::to_string(report).map_err(|e| e.to_string())?;
            println!("{json}");
        }
        OutputFormat::Markdown => print!("{}", format_markdown(report)),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        CaaReport, CacheInfo, DkimReport, DmarcReport, DnsReport, Grade, HeaderCheck, HttpReport,
        MtaStsReport, Score, SecurityHeaders, ServerHeaders, SpfReport,
    };
    use chrono::Utc;
    use std::collections::BTreeMap;

    fn sample_report() -> ScanReport {
        ScanReport {
            domain: "example.com".to_owned(),
            scanned_at: Utc::now(),
            cached: false,
            duration_ms: 120,
            score: Score {
                grade: Grade::B,
                errors: 0,
                warnings: 1,
                passed: 10,
            },
            dns: DnsReport {
                mx: vec![],
                detected_mail_provider: "Google Workspace".to_owned(),
                spf: SpfReport {
                    records_found: 1,
                    raw: Some("v=spf1 include:_spf.google.com ~all".to_owned()),
                    total_lookups: 4,
                    void_lookups: 0,
                    all_qualifier: Some("~all".to_owned()),
                    tree: None,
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
                    note: String::new(),
                    probed: vec![],
                    issues: vec![],
                },
                caa: CaaReport {
                    found: false,
                    records: vec![],
                    inherited_from: None,
                    issues: vec![],
                },
                mta_sts: MtaStsReport {
                    found: false,
                    id: None,
                    raw: None,
                    policy_mode: None,
                    tls_rpt_found: false,
                    tls_rpt_raw: None,
                    issues: vec![],
                },
                issues: vec![],
            },
            http: HttpReport {
                redirect_chain: vec![],
                www_status: None,
                tls: None,
                server_headers: ServerHeaders {
                    server: None,
                    x_powered_by: None,
                },
                security_headers: SecurityHeaders {
                    hsts: HeaderCheck {
                        present: false,
                        value: None,
                    },
                    nosniff: HeaderCheck {
                        present: false,
                        value: None,
                    },
                    frame_protection: HeaderCheck {
                        present: false,
                        value: None,
                    },
                    referrer_policy: HeaderCheck {
                        present: false,
                        value: None,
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
                issues: vec![],
            },
            fixes: vec![],
        }
    }

    #[test]
    fn parse_batch_domains_filters_comments_blanks_and_duplicates() {
        let input = "\n# Target list\nExample.COM\n  badtrip.software  \nexample.com\n# end\n";
        assert_eq!(
            parse_batch_domains(input),
            vec!["example.com".to_owned(), "badtrip.software".to_owned()]
        );
    }

    #[test]
    fn parse_batch_domains_strips_utf8_bom() {
        let input = "\u{feff}# Target list\r\nExample.COM\r\n\u{feff}badtrip.software\r\n";
        assert_eq!(
            parse_batch_domains(input),
            vec!["example.com".to_owned(), "badtrip.software".to_owned()]
        );
    }

    #[test]
    fn formats_summary_and_markdown() {
        let mut report = sample_report();
        report.dns.issues.push(crate::model::Issue {
            code: "MX_LOOKUP_FAILED".to_owned(),
            severity: Severity::Warn,
            message: "MX lookup timed out.".to_owned(),
        });
        report.dns.dkim.issues.push(crate::model::Issue {
            code: "M365_MISSING_DKIM".to_owned(),
            severity: Severity::Warn,
            message: "Microsoft 365 standard DKIM selectors missing.".to_owned(),
        });
        let line = format_summary_line(&report);
        assert!(line.contains("example.com"));
        assert!(line.contains("[B]"));
        assert!(line.contains("SPF 4/10"));
        assert!(line.contains("DMARC p=quarantine"));
        assert!(line.contains("CDN=Cloudflare"));

        let md = format_markdown(&report);
        assert!(md.contains("# Mail & Edge X-Ray: `example.com` (Grade B)"));
        assert!(md.contains("Google Workspace"));
        assert!(md.contains("MX_LOOKUP_FAILED"));
        assert!(md.contains("M365_MISSING_DKIM"));
    }
}

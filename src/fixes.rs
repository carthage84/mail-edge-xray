//! Scoring (`A`-`F`) and Minimal Fix Patch generator.

use std::collections::HashSet;

use crate::model::{DnsReport, Fix, Grade, HttpReport, Issue, Score, Severity, SpfNode};

/// Aggregates all findings into a `Score` (`A`..`F`).
pub fn calculate_score(dns: &DnsReport, http: &HttpReport, extra_issues: &[Issue]) -> Score {
    let mut errors = 0usize;
    let mut warnings = 0usize;

    let all_issues = dns
        .issues
        .iter()
        .chain(dns.spf.issues.iter())
        .chain(dns.dmarc.issues.iter())
        .chain(dns.dkim.issues.iter())
        .chain(dns.caa.issues.iter())
        .chain(dns.mta_sts.issues.iter())
        .chain(http.issues.iter())
        .chain(extra_issues.iter());

    for issue in all_issues {
        match issue.severity {
            Severity::Error => errors += 1,
            Severity::Warn => warnings += 1,
            Severity::Info | Severity::Pass => {}
        }
    }

    let passed = count_passed_checks(dns, http);
    let grade = match (errors, warnings) {
        (0, 0) => Grade::A,
        (0, 1..=2) => Grade::B,
        (0, _) | (1, 0..=2) => Grade::C,
        (1, _) | (2, _) => Grade::D,
        _ => Grade::F,
    };

    Score {
        grade,
        errors,
        warnings,
        passed,
    }
}

fn count_passed_checks(dns: &DnsReport, http: &HttpReport) -> usize {
    let mut passed = 0usize;

    // 1. Healthy SPF
    if dns.spf.records_found == 1
        && !dns
            .spf
            .issues
            .iter()
            .any(|i| matches!(i.severity, Severity::Error | Severity::Warn))
    {
        passed += 1;
    }

    // 2. Enforced DMARC (quarantine or reject; respect `sp=` when inherited on a subdomain)
    let effective_dmarc_policy = if dns.dmarc.inherited_from.is_some() {
        dns.dmarc
            .tags
            .get("sp")
            .filter(|v| !v.trim().is_empty())
            .or_else(|| dns.dmarc.tags.get("p"))
    } else {
        dns.dmarc.tags.get("p")
    };
    if dns.dmarc.found
        && effective_dmarc_policy.is_some_and(|p| {
            p.eq_ignore_ascii_case("quarantine") || p.eq_ignore_ascii_case("reject")
        })
    {
        passed += 1;
    }

    // 3. DKIM selector found (or parked domain without active MX)
    if dns.mx.is_empty() || dns.dkim.probed.iter().any(|d| d.found) {
        passed += 1;
    }

    // 4. CAA present with an `issue` tag (not iodef-only or issuewild-only)
    if dns.caa.found
        && !dns
            .caa
            .issues
            .iter()
            .any(|i| matches!(i.code.as_str(), "CAA_NO_ISSUE_TAG" | "CAA_ISSUEWILD_ONLY"))
    {
        passed += 1;
    }

    // 5. MTA-STS enforced (policy mode verified as enforce)
    if dns.mta_sts.found && dns.mta_sts.policy_mode.as_deref() == Some("enforce") {
        passed += 1;
    }

    // 6. Clean HTTPS redirect
    if !http.redirect_chain.is_empty()
        && !http.issues.iter().any(|i| {
            matches!(
                i.code.as_str(),
                "NO_HTTPS_REDIRECT" | "TEMPORARY_HTTPS_REDIRECT" | "DOUBLE_REDIRECT_HOP"
            )
        })
    {
        passed += 1;
    }

    // 7. Valid TLS
    if http.tls.as_ref().is_some_and(|t| t.valid && t.san_matches) {
        passed += 1;
    }

    // 8-12. Core 5 security headers
    let h = &http.security_headers;
    if h.hsts.present
        && !http
            .issues
            .iter()
            .any(|i| i.code == "WEAK_HSTS_MAX_AGE" && i.severity != Severity::Info)
    {
        passed += 1;
    }
    if h.nosniff.present && !http.issues.iter().any(|i| i.code == "MISSING_NOSNIFF") {
        passed += 1;
    }
    if h.frame_protection.present {
        passed += 1;
    }
    if h.referrer_policy.present {
        passed += 1;
    }
    if h.permissions_policy.present {
        passed += 1;
    }

    passed
}

/// Generates minimal, copy-pasteable fixes for every actionable issue in the scan report.
pub fn generate_fixes(
    domain: &str,
    dns: &DnsReport,
    http: &HttpReport,
    extra_issues: &[Issue],
) -> Vec<Fix> {
    let mut fixes = Vec::new();
    let codes = collect_issue_codes(dns, http, extra_issues);

    // --- SPF fixes ---
    if codes.contains("MISSING_SPF") {
        let include = match dns.detected_mail_provider.as_str() {
            "Google Workspace" => "include:_spf.google.com ",
            "Microsoft 365" => "include:spf.protection.outlook.com ",
            _ => "",
        };
        fixes.push(Fix {
            category: "spf".to_owned(),
            severity: Severity::Error,
            title: "Publish an SPF TXT record".to_owned(),
            snippet: format!("v=spf1 {include}~all"),
        });
    } else if codes.contains("PARKED_NO_SPF") {
        fixes.push(Fix {
            category: "spf".to_owned(),
            severity: Severity::Warn,
            title: "Lock down parked domain with SPF -all (RFC 7505)".to_owned(),
            snippet: "v=spf1 -all".to_owned(),
        });
    }

    if codes.contains("MULTIPLE_SPF_RECORDS") {
        fixes.push(Fix {
            category: "spf".to_owned(),
            severity: Severity::Error,
            title: "Merge multiple v=spf1 records into a single TXT record".to_owned(),
            snippet: format!(
                "; Combine all mechanisms into ONE TXT record at {domain} (RFC 7208 allows at most one v=spf1 record)."
            ),
        });
    }

    if codes.contains("UNKNOWN_MECHANISM")
        && let Some(raw) = &dns.spf.raw
    {
        let snippet = repair_unknown_spf_mechanisms(raw).unwrap_or_else(|| {
            format!(
                "; Remove or correct unrecognized SPF token(s) in:\n; {raw}\n; Valid RFC 7208 tokens: ip4:, ip6:, include:, a, mx, exists:, redirect=, all."
            )
        });
        fixes.push(Fix {
            category: "spf".to_owned(),
            severity: Severity::Error,
            title: "Fix invalid SPF mechanism syntax (PermError)".to_owned(),
            snippet,
        });
    }

    if codes.contains("DEAD_AFTER_ALL")
        && let Some(raw) = &dns.spf.raw
    {
        fixes.push(Fix {
            category: "spf".to_owned(),
            severity: Severity::Error,
            title: "Move mechanisms placed after 'all' before a single terminal qualifier"
                .to_owned(),
            snippet: repair_dead_after_all(raw),
        });
    }

    if codes.contains("MISSING_MX_PROVIDER_IN_SPF")
        && let Some(raw) = &dns.spf.raw
    {
        let include = match dns.detected_mail_provider.as_str() {
            "Microsoft 365" => "include:spf.protection.outlook.com",
            _ => "include:_spf.google.com",
        };
        fixes.push(Fix {
            category: "spf".to_owned(),
            severity: Severity::Error,
            title: format!("Add {include} to SPF for {}", dns.detected_mail_provider),
            snippet: insert_before_all(raw, include),
        });
    }

    if codes.contains("PLUS_ALL")
        && let Some(raw) = &dns.spf.raw
    {
        fixes.push(Fix {
            category: "spf".to_owned(),
            severity: Severity::Error,
            title: "Replace permissive '+all' with '~all'".to_owned(),
            snippet: replace_plus_all(raw),
        });
    }

    if (codes.contains("LOOKUP_LIMIT_EXCEEDED") || codes.contains("LOOKUP_CLIFF"))
        && let Some(tree) = &dns.spf.tree
    {
        let mut child_costs: Vec<(&str, usize)> = tree
            .children
            .iter()
            .map(|c| (c.domain.as_str(), c.lookup_cost + 1))
            .collect();
        child_costs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
        let breakdown: Vec<String> = child_costs
            .into_iter()
            .take(5)
            .map(|(d, cost)| format!("{d} ({cost} lookups)"))
            .collect();
        let sev = if codes.contains("LOOKUP_LIMIT_EXCEEDED") {
            Severity::Error
        } else {
            Severity::Warn
        };
        fixes.push(Fix {
            category: "spf".to_owned(),
            severity: sev,
            title: "Reduce SPF DNS lookup count (limit: 10)".to_owned(),
            snippet: format!(
                "; Heaviest includes: {}\n; Remove unused senders or flatten static IP ranges.",
                if breakdown.is_empty() {
                    "direct a/mx/include mechanisms".to_owned()
                } else {
                    breakdown.join(", ")
                }
            ),
        });
    }

    // --- DMARC fixes ---
    if codes.contains("MISSING_DMARC") {
        let snippet = if dns.mx.is_empty() {
            "v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s;".to_owned()
        } else {
            format!("v=DMARC1; p=none; rua=mailto:dmarc@{domain}; fo=1;")
        };
        fixes.push(Fix {
            category: "dmarc".to_owned(),
            severity: Severity::Error,
            title: format!("Publish a DMARC record at _dmarc.{domain}"),
            snippet,
        });
    } else if codes.contains("DMARC_NONE_NO_RUA") {
        fixes.push(Fix {
            category: "dmarc".to_owned(),
            severity: Severity::Warn,
            title: "Add an aggregate report address (rua=) to DMARC".to_owned(),
            snippet: format!("v=DMARC1; p=none; rua=mailto:dmarc@{domain}; fo=1;"),
        });
    } else if codes.contains("DMARC_MONITORING_ONLY") {
        fixes.push(Fix {
            category: "dmarc".to_owned(),
            severity: Severity::Info,
            title: "Enforce DMARC by upgrading p=none to p=quarantine".to_owned(),
            snippet: format!("v=DMARC1; p=quarantine; rua=mailto:dmarc@{domain};"),
        });
    } else if codes.contains("PARKED_DMARC_NOT_REJECT") {
        fixes.push(Fix {
            category: "dmarc".to_owned(),
            severity: Severity::Warn,
            title: "Set DMARC p=reject on parked/non-sending domain".to_owned(),
            snippet: "v=DMARC1; p=reject; sp=reject;".to_owned(),
        });
    }

    // --- DKIM fixes ---
    if codes.contains("M365_MISSING_DKIM") {
        fixes.push(Fix {
            category: "dkim".to_owned(),
            severity: Severity::Warn,
            title: "Publish Microsoft 365 DKIM CNAMEs (selector1 & selector2)".to_owned(),
            snippet: format!(
                "selector1._domainkey.{domain} CNAME selector1-<tenant-guid>._domainkey.<tenant>.onmicrosoft.com\nselector2._domainkey.{domain} CNAME selector2-<tenant-guid>._domainkey.<tenant>.onmicrosoft.com"
            ),
        });
    }

    // --- HTTP fixes ---
    let is_shopify = http
        .cache
        .detected_cdn
        .as_deref()
        .is_some_and(|c| c.starts_with("Shopify"));
    let is_vercel = http.cache.detected_cdn.as_deref() == Some("Vercel");

    let mut missing_headers: Vec<(&str, &str)> = Vec::new();
    if has_actionable_http_issue(http, "MISSING_HSTS")
        || has_actionable_http_issue(http, "WEAK_HSTS_MAX_AGE")
    {
        missing_headers.push(("Strict-Transport-Security", "max-age=31536000"));
    }
    if has_actionable_http_issue(http, "MISSING_NOSNIFF") {
        missing_headers.push(("X-Content-Type-Options", "nosniff"));
    }
    if has_actionable_http_issue(http, "MISSING_FRAME_PROTECTION") {
        missing_headers.push(("X-Frame-Options", "SAMEORIGIN"));
    }
    if has_actionable_http_issue(http, "MISSING_REFERRER_POLICY")
        || has_actionable_http_issue(http, "WEAK_REFERRER_POLICY")
    {
        missing_headers.push(("Referrer-Policy", "strict-origin-when-cross-origin"));
    }
    if has_actionable_http_issue(http, "MISSING_PERMISSIONS_POLICY") {
        missing_headers.push((
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=()",
        ));
    }

    if !missing_headers.is_empty() && !is_shopify {
        if is_vercel {
            let entries: Vec<String> = missing_headers
                .iter()
                .map(|(k, v)| format!("        {{ \"key\": \"{k}\", \"value\": \"{v}\" }}"))
                .collect();
            let snippet = format!(
                "{{\n  \"headers\": [\n    {{\n      \"source\": \"/(.*)\",\n      \"headers\": [\n{}\n      ]\n    }}\n  ]\n}}",
                entries.join(",\n")
            );
            fixes.push(Fix {
                category: "http".to_owned(),
                severity: Severity::Warn,
                title: "Add missing HTTP security headers (vercel.json)".to_owned(),
                snippet,
            });
        } else {
            let header_lines: Vec<String> = missing_headers
                .iter()
                .map(|(k, v)| format!("add_header {k} \"{v}\" always;"))
                .collect();
            fixes.push(Fix {
                category: "http".to_owned(),
                severity: Severity::Warn,
                title: "Add missing HTTP security headers (nginx)".to_owned(),
                snippet: header_lines.join("\n"),
            });
        }
    }

    if !is_shopify && (codes.contains("SERVER_VERSION_LEAK") || codes.contains("X_POWERED_BY_LEAK"))
    {
        if is_vercel {
            if codes.contains("X_POWERED_BY_LEAK") {
                fixes.push(Fix {
                    category: "http".to_owned(),
                    severity: Severity::Warn,
                    title: "Suppress X-Powered-By header (Next.js / Vercel)".to_owned(),
                    snippet: "// next.config.js\nmodule.exports = { poweredByHeader: false };"
                        .to_owned(),
                });
            }
        } else {
            let mut lines = Vec::new();
            if codes.contains("SERVER_VERSION_LEAK") {
                lines.push("server_tokens off;");
            }
            if codes.contains("X_POWERED_BY_LEAK") {
                lines
                    .push("fastcgi_hide_header X-Powered-By; # or proxy_hide_header X-Powered-By;");
            }
            fixes.push(Fix {
                category: "http".to_owned(),
                severity: Severity::Warn,
                title: "Suppress server & runtime version banners".to_owned(),
                snippet: lines.join("\n"),
            });
        }
    }

    if !is_shopify
        && (codes.contains("NO_HTTPS_REDIRECT")
            || codes.contains("TEMPORARY_HTTPS_REDIRECT")
            || codes.contains("DOUBLE_REDIRECT_HOP")
            || codes.contains("DUPLICATE_WWW_APEX"))
    {
        let severity = if codes.contains("NO_HTTPS_REDIRECT") {
            Severity::Error
        } else {
            Severity::Warn
        };
        if is_vercel {
            fixes.push(Fix {
                category: "http".to_owned(),
                severity,
                title: "Enforce single-hop canonical 308 HTTPS redirect (Vercel)".to_owned(),
                snippet: format!(
                    "// Vercel Project Settings -> Domains: set {domain} as primary and redirect www.{domain} with 308."
                ),
            });
        } else {
            fixes.push(Fix {
                category: "http".to_owned(),
                severity,
                title: "Enforce single-hop canonical 301 HTTPS redirect".to_owned(),
                snippet: format!(
                    "server {{\n    listen 80;\n    server_name {domain} www.{domain};\n    return 301 https://{domain}$request_uri;\n}}"
                ),
            });
        }
    }

    if has_actionable_http_issue(http, "COOKIE_MISSING_SECURE") && !is_shopify {
        fixes.push(Fix {
            category: "http".to_owned(),
            severity: Severity::Warn,
            title: "Harden Set-Cookie flags over HTTPS".to_owned(),
            snippet: "Set-Cookie: session=...; Path=/; Secure; HttpOnly; SameSite=Lax".to_owned(),
        });
    }

    if codes.contains("ORIGIN_IP_LEAK_RISK") {
        fixes.push(Fix {
            category: "origin".to_owned(),
            severity: Severity::Warn,
            title: "Restrict origin HTTP/HTTPS firewall to Cloudflare IPs".to_owned(),
            snippet: "# Allow ports 80/443 only from https://www.cloudflare.com/ips/ (drop direct origin traffic).".to_owned(),
        });
    }

    fixes
}

fn has_actionable_http_issue(http: &HttpReport, code: &str) -> bool {
    http.issues
        .iter()
        .any(|i| i.code == code && matches!(i.severity, Severity::Error | Severity::Warn))
}

fn collect_issue_codes<'a>(
    dns: &'a DnsReport,
    http: &'a HttpReport,
    extra: &'a [Issue],
) -> HashSet<&'a str> {
    dns.issues
        .iter()
        .chain(dns.spf.issues.iter())
        .chain(dns.dmarc.issues.iter())
        .chain(dns.dkim.issues.iter())
        .chain(dns.caa.issues.iter())
        .chain(dns.mta_sts.issues.iter())
        .chain(http.issues.iter())
        .chain(extra.iter())
        .map(|i| i.code.as_str())
        .collect()
}

fn repair_unknown_spf_mechanisms(raw: &str) -> Option<String> {
    let mut cleaned_tokens = Vec::new();
    let mut changed = false;

    for (idx, token) in raw.split_whitespace().enumerate() {
        if idx == 0 && token.eq_ignore_ascii_case("v=spf1") {
            continue;
        }
        let cleaned = token.trim_end_matches([',', ';']);
        if cleaned != token {
            changed = true;
        }
        if !is_valid_spf_token(cleaned) {
            return None;
        }
        cleaned_tokens.push(cleaned.to_owned());
    }

    if !changed {
        return None;
    }

    let candidate = if cleaned_tokens.is_empty() {
        "v=spf1 ~all".to_owned()
    } else {
        format!("v=spf1 {}", cleaned_tokens.join(" "))
    };
    Some(repair_dead_after_all(&candidate))
}

fn is_valid_spf_token(token: &str) -> bool {
    if token.is_empty() {
        return false;
    }
    let lower = token.to_ascii_lowercase();
    if lower.starts_with("redirect=") || lower.starts_with("exp=") {
        return true;
    }
    let body = lower.trim_start_matches(['+', '-', '~', '?']);
    body == "all"
        || body == "a"
        || body.starts_with("a:")
        || body.starts_with("a/")
        || body == "mx"
        || body.starts_with("mx:")
        || body.starts_with("mx/")
        || body == "ptr"
        || body.starts_with("ptr:")
        || body.starts_with("ip4:")
        || body.starts_with("ip6:")
        || body.starts_with("include:")
        || body.starts_with("exists:")
}

fn repair_dead_after_all(raw: &str) -> String {
    let mut mechanisms = Vec::new();
    let mut first_all: Option<String> = None;

    for (idx, token) in raw.split_whitespace().enumerate() {
        if idx == 0 && token.eq_ignore_ascii_case("v=spf1") {
            continue;
        }
        let body = token.trim_start_matches(['+', '-', '~', '?']);
        if body.eq_ignore_ascii_case("all") {
            if first_all.is_none() {
                first_all = Some(if token.len() == 3 {
                    "+all".to_owned()
                } else {
                    token.to_ascii_lowercase()
                });
            }
            continue;
        }
        mechanisms.push(token.to_owned());
    }

    let terminal = first_all.unwrap_or_else(|| "~all".to_owned());
    if mechanisms.is_empty() {
        format!("v=spf1 {terminal}")
    } else {
        format!("v=spf1 {} {terminal}", mechanisms.join(" "))
    }
}

fn insert_before_all(raw: &str, new_mech: &str) -> String {
    let mut tokens: Vec<String> = raw.split_whitespace().map(str::to_owned).collect();
    if let Some(pos) = tokens.iter().position(|t| {
        t.trim_start_matches(['+', '-', '~', '?'])
            .eq_ignore_ascii_case("all")
    }) {
        tokens.insert(pos, new_mech.to_owned());
    } else {
        tokens.push(new_mech.to_owned());
        tokens.push("~all".to_owned());
    }
    tokens.join(" ")
}

fn replace_plus_all(raw: &str) -> String {
    raw.split_whitespace()
        .map(|t| {
            if t.eq_ignore_ascii_case("+all") || t.eq_ignore_ascii_case("all") {
                "~all"
            } else {
                t
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[allow(dead_code)]
fn _tree_has_nodes(node: &SpfNode) -> bool {
    !node.mechanisms.is_empty() || !node.children.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{
        CaaReport, CacheInfo, DkimProbeResult, DkimReport, DmarcReport, HeaderCheck, MtaStsReport,
        MxRecord, RedirectHop, SecurityHeaders, ServerHeaders, SpfMechanism, SpfReport, TlsInfo,
    };
    use std::collections::BTreeMap;

    fn clean_dns() -> DnsReport {
        DnsReport {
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
                tree: None,
                issues: vec![],
            },
            dmarc: DmarcReport {
                found: true,
                records_found: 1,
                raw: Some("v=DMARC1; p=quarantine;".to_owned()),
                tags: BTreeMap::from([("p".to_owned(), "quarantine".to_owned())]),
                inherited_from: None,
                issues: vec![],
            },
            dkim: DkimReport {
                note: String::new(),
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
                id: Some("1".to_owned()),
                raw: Some("v=STSv1; id=1".to_owned()),
                policy_mode: Some("enforce".to_owned()),
                tls_rpt_found: true,
                tls_rpt_raw: None,
                issues: vec![],
            },
            issues: vec![],
        }
    }

    fn clean_http() -> HttpReport {
        HttpReport {
            redirect_chain: vec![RedirectHop {
                url: "https://example.com/".to_owned(),
                status: 200,
                location: None,
            }],
            www_status: Some(301),
            tls: Some(TlsInfo {
                valid: true,
                days_remaining: Some(80),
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
                    present: true,
                    value: Some("camera=()".to_owned()),
                },
            },
            cache: CacheInfo {
                cache_control: None,
                cf_cache_status: None,
                detected_cdn: None,
                x_cache: None,
                sets_cookie_on_home: false,
            },
            origin_leak_warning: None,
            issues: vec![],
        }
    }

    #[test]
    fn clean_report_scores_grade_a_with_zero_fixes() {
        let dns = clean_dns();
        let http = clean_http();
        let score = calculate_score(&dns, &http, &[]);
        assert_eq!(score.grade, Grade::A);
        assert_eq!(score.errors, 0);
        assert_eq!(score.warnings, 0);
        assert_eq!(score.passed, 12);
        assert!(generate_fixes("example.com", &dns, &http, &[]).is_empty());
    }

    #[test]
    fn repairs_dead_after_all_spf() {
        let mut dns = clean_dns();
        dns.spf.raw =
            Some("v=spf1 ip4:198.51.100.1 -all include:mailsenders.netsuite.com ~all".to_owned());
        dns.spf.issues.push(Issue {
            code: "DEAD_AFTER_ALL".to_owned(),
            severity: Severity::Error,
            message: "dead".to_owned(),
        });

        let fixes = generate_fixes("example.com", &dns, &clean_http(), &[]);
        let spf_fix = fixes.iter().find(|f| f.category == "spf").unwrap();
        assert_eq!(
            spf_fix.snippet,
            "v=spf1 ip4:198.51.100.1 include:mailsenders.netsuite.com -all"
        );
    }

    #[test]
    fn generates_minimal_http_header_patch_only_for_missing_headers() {
        let mut dns = clean_dns();
        dns.spf.raw = Some("v=spf1 ip4:198.51.100.1 ~all".to_owned());
        dns.spf.issues.push(Issue {
            code: "MISSING_MX_PROVIDER_IN_SPF".to_owned(),
            severity: Severity::Error,
            message: "missing google".to_owned(),
        });
        dns.dmarc.found = false;
        dns.dmarc.issues.push(Issue {
            code: "MISSING_DMARC".to_owned(),
            severity: Severity::Error,
            message: "missing dmarc".to_owned(),
        });

        let mut http = clean_http();
        http.security_headers.permissions_policy.present = false;
        http.issues.push(Issue {
            code: "MISSING_PERMISSIONS_POLICY".to_owned(),
            severity: Severity::Warn,
            message: "missing".to_owned(),
        });

        let fixes = generate_fixes("example.com", &dns, &http, &[]);
        let spf_fix = fixes.iter().find(|f| f.category == "spf").unwrap();
        assert_eq!(
            spf_fix.snippet,
            "v=spf1 ip4:198.51.100.1 include:_spf.google.com ~all"
        );

        let http_fix = fixes.iter().find(|f| f.category == "http").unwrap();
        assert!(http_fix.snippet.contains("Permissions-Policy"));
        assert!(!http_fix.snippet.contains("Strict-Transport-Security"));
        assert!(!http_fix.snippet.contains("X-Content-Type-Options"));

        let score = calculate_score(&dns, &http, &[]);
        assert_eq!(score.grade, Grade::D);
        assert_eq!(score.errors, 2);
        assert_eq!(score.warnings, 1);
    }

    #[test]
    fn lookup_limit_fix_lists_heaviest_children() {
        let mut dns = clean_dns();
        dns.spf.tree = Some(SpfNode {
            domain: "example.com".to_owned(),
            raw: None,
            mechanisms: vec![SpfMechanism {
                raw: "include:heavy.test".to_owned(),
                mech_type: "include".to_owned(),
                cost: 1,
                unreachable: false,
            }],
            children: vec![SpfNode {
                domain: "heavy.test".to_owned(),
                raw: None,
                mechanisms: vec![],
                children: vec![],
                lookup_cost: 4,
                issues: vec![],
            }],
            lookup_cost: 5,
            issues: vec![],
        });
        dns.spf.issues.push(Issue {
            code: "LOOKUP_LIMIT_EXCEEDED".to_owned(),
            severity: Severity::Error,
            message: "11/10".to_owned(),
        });

        let fixes = generate_fixes("example.com", &dns, &clean_http(), &[]);
        let spf_fix = fixes.iter().find(|f| f.category == "spf").unwrap();
        assert!(spf_fix.snippet.contains("heavy.test (5 lookups)"));
    }

    #[test]
    fn repairs_unknown_spf_mechanism_typo_and_provides_fallback() {
        let mut dns = clean_dns();
        dns.spf.raw = Some(
            "v=spf1 include:_spf.google.com -all, include:customer-spf.webshipper.com".to_owned(),
        );
        dns.spf.issues.push(Issue {
            code: "UNKNOWN_MECHANISM".to_owned(),
            severity: Severity::Error,
            message: "permerror".to_owned(),
        });

        let fixes = generate_fixes("example.com", &dns, &clean_http(), &[]);
        let spf_fix = fixes.iter().find(|f| f.category == "spf").unwrap();
        assert_eq!(spf_fix.severity, Severity::Error);
        assert_eq!(
            spf_fix.snippet,
            "v=spf1 include:_spf.google.com include:customer-spf.webshipper.com -all"
        );

        let mut dns_unknown = clean_dns();
        dns_unknown.spf.raw = Some("v=spf1 bogus_mech ~all".to_owned());
        dns_unknown.spf.issues.push(Issue {
            code: "UNKNOWN_MECHANISM".to_owned(),
            severity: Severity::Error,
            message: "permerror".to_owned(),
        });
        let fallback_fixes = generate_fixes("example.com", &dns_unknown, &clean_http(), &[]);
        let fallback = fallback_fixes.iter().find(|f| f.category == "spf").unwrap();
        assert!(
            fallback
                .snippet
                .contains("Remove or correct unrecognized SPF token(s)")
        );
        assert!(fallback.snippet.contains("bogus_mech"));
    }

    #[test]
    fn shopify_platform_emits_no_nginx_or_cookie_snippets() {
        let dns = clean_dns();
        let mut http = clean_http();
        http.cache.detected_cdn = Some("Shopify (Cloudflare)".to_owned());
        http.issues.push(Issue {
            code: "WEAK_HSTS_MAX_AGE".to_owned(),
            severity: Severity::Info,
            message: "managed by Shopify".to_owned(),
        });
        http.issues.push(Issue {
            code: "COOKIE_MISSING_SECURE".to_owned(),
            severity: Severity::Info,
            message: "managed by Shopify".to_owned(),
        });

        let fixes = generate_fixes("shop.example.com", &dns, &http, &[]);
        assert!(!fixes.iter().any(|f| f.category == "http"));
    }

    #[test]
    fn vercel_platform_emits_vercel_json_headers_snippet() {
        let dns = clean_dns();
        let mut http = clean_http();
        http.cache.detected_cdn = Some("Vercel".to_owned());
        http.security_headers.permissions_policy.present = false;
        http.issues.push(Issue {
            code: "MISSING_PERMISSIONS_POLICY".to_owned(),
            severity: Severity::Warn,
            message: "missing".to_owned(),
        });

        let fixes = generate_fixes("app.example.com", &dns, &http, &[]);
        let http_fix = fixes.iter().find(|f| f.category == "http").unwrap();
        assert!(http_fix.title.contains("vercel.json"));
        assert!(http_fix.snippet.contains("\"Permissions-Policy\""));
        assert!(!http_fix.snippet.contains("add_header"));
    }
}

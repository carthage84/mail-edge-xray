//! Recursive RFC 7208 SPF parser, lookup-cost calculator, and misconfiguration auditor.

use std::collections::HashSet;
use std::future::Future;
use std::pin::Pin;

use crate::dns::{DnsError, DnsLookup};
use crate::model::{Issue, MxRecord, Severity, SpfMechanism, SpfNode, SpfReport};

/// RFC 7208 §4.6.4 maximum DNS-querying mechanisms/modifiers per evaluation.
pub const MAX_DNS_LOOKUPS: usize = 10;
/// RFC 7208 §4.6.4 maximum void lookups (NXDOMAIN / NODATA) per evaluation.
pub const MAX_VOID_LOOKUPS: usize = 2;
/// Defensive maximum include/redirect recursion depth.
pub const MAX_RECURSION_DEPTH: usize = 10;
/// Hard cap on total DNS queries issued during a single SPF analysis.
pub const MAX_TOTAL_DNS_QUERIES: usize = 25;

struct SpfContext {
    total_lookups: usize,
    void_lookups: usize,
    queries_used: usize,
    all_qualifier: Option<String>,
    reachable_domains: HashSet<String>,
}

impl SpfContext {
    fn new(root_domain: &str) -> Self {
        let mut reachable_domains = HashSet::new();
        reachable_domains.insert(root_domain.to_ascii_lowercase());
        Self {
            total_lookups: 0,
            void_lookups: 0,
            queries_used: 0,
            all_qualifier: None,
            reachable_domains,
        }
    }
}

/// Analyzes the SPF configuration for `domain` recursively using `dns`.
pub async fn analyze_spf<D: DnsLookup + ?Sized>(
    dns: &D,
    domain: &str,
    mx_records: &[MxRecord],
) -> SpfReport {
    let domain_lower = domain.to_ascii_lowercase();
    let mut ctx = SpfContext::new(&domain_lower);
    let mut root_issues = Vec::new();

    ctx.queries_used += 1;
    let spf_records = match dns.txt(&domain_lower).await {
        Ok(records) => filter_spf_records(records),
        Err(DnsError::NxDomain | DnsError::NoData) => Vec::new(),
        Err(DnsError::LookupFailed(msg)) => {
            root_issues.push(Issue {
                code: "SPF_LOOKUP_FAILED".to_owned(),
                severity: Severity::Warn,
                message: format!("Failed to query root TXT records for {domain_lower}: {msg}"),
            });
            return SpfReport {
                records_found: 0,
                raw: None,
                total_lookups: 0,
                void_lookups: 0,
                all_qualifier: None,
                tree: None,
                issues: root_issues,
            };
        }
    };

    let records_found = spf_records.len();
    if records_found == 0 {
        if mx_records.is_empty() {
            root_issues.push(Issue {
                code: "PARKED_NO_SPF".to_owned(),
                severity: Severity::Warn,
                message: "Domain has no MX and no SPF record; publish 'v=spf1 -all' to prevent spoofing (RFC 7505).".to_owned(),
            });
        } else {
            root_issues.push(Issue {
                code: "MISSING_SPF".to_owned(),
                severity: Severity::Error,
                message: "Domain has MX records but no v=spf1 TXT record.".to_owned(),
            });
        }

        return SpfReport {
            records_found: 0,
            raw: None,
            total_lookups: 0,
            void_lookups: 0,
            all_qualifier: None,
            tree: None,
            issues: root_issues,
        };
    }

    if records_found > 1 {
        root_issues.push(Issue {
            code: "MULTIPLE_SPF_RECORDS".to_owned(),
            severity: Severity::Error,
            message: format!(
                "Found {records_found} v=spf1 TXT records; RFC 7208 requires at most one (causes PermError)."
            ),
        });
    }

    let raw_root = spf_records[0].clone();
    let mut active_path = HashSet::new();
    let mut tree = eval_node(
        dns,
        &domain_lower,
        raw_root.clone(),
        0,
        true,
        &mut active_path,
        &mut ctx,
    )
    .await;

    let mut root_level_issues = root_issues;

    if ctx.total_lookups > MAX_DNS_LOOKUPS {
        root_level_issues.push(Issue {
            code: "LOOKUP_LIMIT_EXCEEDED".to_owned(),
            severity: Severity::Error,
            message: format!(
                "SPF requires {} DNS lookups, exceeding the RFC 7208 limit of {MAX_DNS_LOOKUPS} (PermError).",
                ctx.total_lookups
            ),
        });
    } else if ctx.total_lookups >= 9 {
        root_level_issues.push(Issue {
            code: "LOOKUP_CLIFF".to_owned(),
            severity: Severity::Warn,
            message: format!(
                "SPF uses {}/{MAX_DNS_LOOKUPS} DNS lookups; adding one more include will cause PermError.",
                ctx.total_lookups
            ),
        });
    }

    if ctx.void_lookups > MAX_VOID_LOOKUPS {
        root_level_issues.push(Issue {
            code: "VOID_LOOKUP_LIMIT_EXCEEDED".to_owned(),
            severity: Severity::Error,
            message: format!(
                "SPF triggered {} void lookups (NXDOMAIN/NODATA), exceeding the RFC 7208 limit of {MAX_VOID_LOOKUPS}.",
                ctx.void_lookups
            ),
        });
    }

    check_mx_provider_coverage(mx_records, &ctx.reachable_domains, &mut root_level_issues);
    tree.issues.extend(root_level_issues.iter().cloned());
    dedup_issues(&mut tree.issues);

    let mut issues = root_level_issues;
    collect_node_issues(&tree, &mut issues);
    dedup_issues(&mut issues);

    SpfReport {
        records_found,
        raw: Some(raw_root),
        total_lookups: ctx.total_lookups,
        void_lookups: ctx.void_lookups,
        all_qualifier: ctx.all_qualifier,
        tree: Some(tree),
        issues,
    }
}

fn eval_node<'a, D: DnsLookup + ?Sized>(
    dns: &'a D,
    domain: &'a str,
    raw: String,
    depth: usize,
    is_effective_terminal: bool,
    active_path: &'a mut HashSet<String>,
    ctx: &'a mut SpfContext,
) -> Pin<Box<dyn Future<Output = SpfNode> + Send + 'a>> {
    Box::pin(async move {
        let domain_lower = domain.to_ascii_lowercase();
        active_path.insert(domain_lower.clone());

        let mut mechanisms = Vec::new();
        let mut children = Vec::new();
        let mut node_issues = Vec::new();
        let mut own_cost: usize = 0;

        let mut seen_all = false;
        let mut dead_after_all_flagged = false;
        let mut pending_redirect: Option<(usize, String)> = None;

        let tokens = raw.split_whitespace();
        for (idx, token) in tokens.enumerate() {
            if idx == 0 && token.eq_ignore_ascii_case("v=spf1") {
                continue;
            }

            if seen_all {
                mechanisms.push(SpfMechanism {
                    raw: token.to_owned(),
                    mech_type: classify_raw_token(token).to_owned(),
                    cost: 0,
                    unreachable: true,
                });
                if !dead_after_all_flagged {
                    node_issues.push(Issue {
                        code: "DEAD_AFTER_ALL".to_owned(),
                        severity: Severity::Error,
                        message: format!(
                            "Mechanism '{token}' appears after 'all' in {domain_lower} and will never be evaluated."
                        ),
                    });
                    dead_after_all_flagged = true;
                }
                continue;
            }

            if let Some(target) = strip_prefix_ignore_ascii_case(token, "redirect=") {
                let mech_idx = mechanisms.len();
                mechanisms.push(SpfMechanism {
                    raw: token.to_owned(),
                    mech_type: "redirect".to_owned(),
                    cost: 1,
                    unreachable: false,
                });
                if pending_redirect.is_some() {
                    node_issues.push(Issue {
                        code: "DUPLICATE_REDIRECT".to_owned(),
                        severity: Severity::Warn,
                        message: format!("Multiple redirect= modifiers found in {domain_lower}."),
                    });
                } else {
                    pending_redirect = Some((mech_idx, target.to_owned()));
                }
                continue;
            }

            if let Some(target) = strip_prefix_ignore_ascii_case(token, "exp=") {
                let _ = target;
                mechanisms.push(SpfMechanism {
                    raw: token.to_owned(),
                    mech_type: "exp".to_owned(),
                    cost: 0,
                    unreachable: false,
                });
                continue;
            }

            let (qualifier, body) = split_qualifier(token);

            if body.eq_ignore_ascii_case("all") {
                seen_all = true;
                let normalized_all = format!("{qualifier}all");
                if is_effective_terminal {
                    ctx.all_qualifier = Some(normalized_all.clone());
                }
                if qualifier == '+' {
                    node_issues.push(Issue {
                        code: "PLUS_ALL".to_owned(),
                        severity: Severity::Error,
                        message: format!(
                            "'+all' in {domain_lower} permits any server on the internet to send mail for this domain."
                        ),
                    });
                } else if qualifier == '?' && is_effective_terminal {
                    node_issues.push(Issue {
                        code: "NEUTRAL_ALL".to_owned(),
                        severity: Severity::Warn,
                        message: format!(
                            "'?all' in {domain_lower} provides no spoofing protection; prefer '~all' or '-all'."
                        ),
                    });
                }
                mechanisms.push(SpfMechanism {
                    raw: token.to_owned(),
                    mech_type: "all".to_owned(),
                    cost: 0,
                    unreachable: false,
                });
                continue;
            }

            if let Some(ip_arg) = strip_prefix_ignore_ascii_case(body, "ip4:") {
                if !is_valid_spf_ip4(ip_arg) {
                    node_issues.push(Issue {
                        code: "INVALID_SPF_IP".to_owned(),
                        severity: Severity::Error,
                        message: format!(
                            "Malformed ip4 mechanism '{token}' in {domain_lower} causes SPF PermError (RFC 7208 §5.6)."
                        ),
                    });
                }
                mechanisms.push(SpfMechanism {
                    raw: token.to_owned(),
                    mech_type: "ip4".to_owned(),
                    cost: 0,
                    unreachable: false,
                });
                continue;
            }

            if let Some(ip_arg) = strip_prefix_ignore_ascii_case(body, "ip6:") {
                if !is_valid_spf_ip6(ip_arg) {
                    node_issues.push(Issue {
                        code: "INVALID_SPF_IP".to_owned(),
                        severity: Severity::Error,
                        message: format!(
                            "Malformed ip6 mechanism '{token}' in {domain_lower} causes SPF PermError (RFC 7208 §5.6)."
                        ),
                    });
                }
                mechanisms.push(SpfMechanism {
                    raw: token.to_owned(),
                    mech_type: "ip6".to_owned(),
                    cost: 0,
                    unreachable: false,
                });
                continue;
            }

            if let Some(target) = strip_prefix_ignore_ascii_case(body, "include:") {
                ctx.total_lookups += 1;
                own_cost += 1;
                mechanisms.push(SpfMechanism {
                    raw: token.to_owned(),
                    mech_type: "include".to_owned(),
                    cost: 1,
                    unreachable: false,
                });

                if let Some(child) = eval_target_branch(
                    dns,
                    target,
                    depth + 1,
                    false,
                    active_path,
                    ctx,
                    &mut node_issues,
                )
                .await
                {
                    children.push(child);
                }
                continue;
            }

            if body.eq_ignore_ascii_case("a")
                || strip_prefix_ignore_ascii_case(body, "a:").is_some()
                || strip_prefix_ignore_ascii_case(body, "a/").is_some()
            {
                ctx.total_lookups += 1;
                own_cost += 1;
                mechanisms.push(SpfMechanism {
                    raw: token.to_owned(),
                    mech_type: "a".to_owned(),
                    cost: 1,
                    unreachable: false,
                });

                let target = extract_domain_arg(body, "a", &domain_lower);
                if !has_spf_macro(&target) && ctx.queries_used < MAX_TOTAL_DNS_QUERIES {
                    if let Err(reason) = validate_spf_target(&target) {
                        node_issues.push(Issue {
                            code: "SPF_DISALLOWED_TARGET".to_owned(),
                            severity: Severity::Warn,
                            message: format!(
                                "Skipped SPF target '{target}' in {domain_lower}: {reason}."
                            ),
                        });
                    } else {
                        ctx.queries_used += 1;
                        if matches!(
                            dns.ips(&target).await,
                            Err(DnsError::NxDomain | DnsError::NoData)
                        ) {
                            ctx.void_lookups += 1;
                        }
                    }
                }
                continue;
            }

            if body.eq_ignore_ascii_case("mx")
                || strip_prefix_ignore_ascii_case(body, "mx:").is_some()
                || strip_prefix_ignore_ascii_case(body, "mx/").is_some()
            {
                ctx.total_lookups += 1;
                own_cost += 1;
                mechanisms.push(SpfMechanism {
                    raw: token.to_owned(),
                    mech_type: "mx".to_owned(),
                    cost: 1,
                    unreachable: false,
                });

                let target = extract_domain_arg(body, "mx", &domain_lower);
                if !has_spf_macro(&target) && ctx.queries_used < MAX_TOTAL_DNS_QUERIES {
                    if let Err(reason) = validate_spf_target(&target) {
                        node_issues.push(Issue {
                            code: "SPF_DISALLOWED_TARGET".to_owned(),
                            severity: Severity::Warn,
                            message: format!(
                                "Skipped SPF target '{target}' in {domain_lower}: {reason}."
                            ),
                        });
                    } else {
                        ctx.queries_used += 1;
                        if matches!(
                            dns.mx(&target).await,
                            Err(DnsError::NxDomain | DnsError::NoData)
                        ) {
                            ctx.void_lookups += 1;
                        }
                    }
                }
                continue;
            }

            if body.eq_ignore_ascii_case("ptr")
                || strip_prefix_ignore_ascii_case(body, "ptr:").is_some()
            {
                ctx.total_lookups += 1;
                own_cost += 1;
                node_issues.push(Issue {
                    code: "PTR_DEPRECATED".to_owned(),
                    severity: Severity::Warn,
                    message: format!(
                        "Deprecated 'ptr' mechanism in {domain_lower} (RFC 7208 §5.5 recommends against it)."
                    ),
                });
                mechanisms.push(SpfMechanism {
                    raw: token.to_owned(),
                    mech_type: "ptr".to_owned(),
                    cost: 1,
                    unreachable: false,
                });
                continue;
            }

            if let Some(exists_target) = strip_prefix_ignore_ascii_case(body, "exists:") {
                ctx.total_lookups += 1;
                own_cost += 1;
                mechanisms.push(SpfMechanism {
                    raw: token.to_owned(),
                    mech_type: "exists".to_owned(),
                    cost: 1,
                    unreachable: false,
                });
                let target = exists_target.trim().to_ascii_lowercase();
                if !target.is_empty()
                    && !has_spf_macro(&target)
                    && ctx.queries_used < MAX_TOTAL_DNS_QUERIES
                {
                    if let Err(reason) = validate_spf_target(&target) {
                        node_issues.push(Issue {
                            code: "SPF_DISALLOWED_TARGET".to_owned(),
                            severity: Severity::Warn,
                            message: format!(
                                "Skipped SPF exists target '{target}' in {domain_lower}: {reason}."
                            ),
                        });
                    } else {
                        ctx.queries_used += 1;
                        if matches!(
                            dns.ips(&target).await,
                            Err(DnsError::NxDomain | DnsError::NoData)
                        ) {
                            ctx.void_lookups += 1;
                        }
                    }
                }
                continue;
            }

            node_issues.push(Issue {
                code: "UNKNOWN_MECHANISM".to_owned(),
                severity: Severity::Error,
                message: format!(
                    "Unrecognized SPF token '{token}' in {domain_lower} causes an immediate PermError (RFC 7208 §4.6.1/§8.1)."
                ),
            });
            mechanisms.push(SpfMechanism {
                raw: token.to_owned(),
                mech_type: "unknown".to_owned(),
                cost: 0,
                unreachable: false,
            });
        }

        if let Some((mech_idx, target)) = pending_redirect {
            if seen_all {
                mechanisms[mech_idx].cost = 0;
                mechanisms[mech_idx].unreachable = true;
                node_issues.push(Issue {
                    code: "REDIRECT_IGNORED_WITH_ALL".to_owned(),
                    severity: Severity::Warn,
                    message: format!(
                        "'redirect={target}' in {domain_lower} is ignored because an 'all' mechanism is present."
                    ),
                });
            } else {
                ctx.total_lookups += 1;
                own_cost += 1;
                if let Some(child) = eval_target_branch(
                    dns,
                    &target,
                    depth + 1,
                    is_effective_terminal,
                    active_path,
                    ctx,
                    &mut node_issues,
                )
                .await
                {
                    children.push(child);
                }
            }
        }

        active_path.remove(&domain_lower);

        let children_cost: usize = children.iter().map(|c| c.lookup_cost).sum();
        SpfNode {
            domain: domain_lower,
            raw: Some(raw),
            mechanisms,
            children,
            lookup_cost: own_cost + children_cost,
            issues: node_issues,
        }
    })
}

async fn eval_target_branch<D: DnsLookup + ?Sized>(
    dns: &D,
    target: &str,
    next_depth: usize,
    is_effective_terminal: bool,
    active_path: &mut HashSet<String>,
    ctx: &mut SpfContext,
    parent_issues: &mut Vec<Issue>,
) -> Option<SpfNode> {
    let target_lower = target.trim().to_ascii_lowercase();
    if target_lower.is_empty() {
        parent_issues.push(Issue {
            code: "INVALID_SPF_TARGET".to_owned(),
            severity: Severity::Error,
            message: "SPF include/redirect has an empty target domain.".to_owned(),
        });
        return None;
    }

    if has_spf_macro(&target_lower) {
        parent_issues.push(Issue {
            code: "MACRO_NOT_EXPANDED".to_owned(),
            severity: Severity::Info,
            message: format!(
                "SPF target '{target_lower}' uses macros and cannot be expanded statically."
            ),
        });
        return None;
    }

    if let Err(reason) = validate_spf_target(&target_lower) {
        parent_issues.push(Issue {
            code: "SPF_DISALLOWED_TARGET".to_owned(),
            severity: Severity::Warn,
            message: format!("Skipped SPF target '{target_lower}': {reason}."),
        });
        return None;
    }

    if active_path.contains(&target_lower) {
        let issue = Issue {
            code: "CIRCULAR_INCLUDE".to_owned(),
            severity: Severity::Error,
            message: format!(
                "Circular SPF reference detected involving '{target_lower}' (PermError)."
            ),
        };
        parent_issues.push(issue.clone());
        return Some(SpfNode {
            domain: target_lower,
            raw: None,
            mechanisms: Vec::new(),
            children: Vec::new(),
            lookup_cost: 0,
            issues: vec![issue],
        });
    }

    if next_depth > MAX_RECURSION_DEPTH {
        parent_issues.push(Issue {
            code: "MAX_DEPTH_EXCEEDED".to_owned(),
            severity: Severity::Error,
            message: format!(
                "SPF recursion depth exceeded {MAX_RECURSION_DEPTH} at '{target_lower}'."
            ),
        });
        return None;
    }

    if ctx.queries_used >= MAX_TOTAL_DNS_QUERIES {
        parent_issues.push(Issue {
            code: "QUERY_BUDGET_EXCEEDED".to_owned(),
            severity: Severity::Warn,
            message: format!(
                "Stopped expanding '{target_lower}' after reaching the {MAX_TOTAL_DNS_QUERIES}-query safety cap."
            ),
        });
        return None;
    }

    ctx.queries_used += 1;
    let txt_res = dns.txt(&target_lower).await;
    match txt_res {
        Ok(records) => {
            let spf_records = filter_spf_records(records);
            if spf_records.is_empty() {
                ctx.void_lookups += 1;
                return Some(SpfNode {
                    domain: target_lower.clone(),
                    raw: None,
                    mechanisms: Vec::new(),
                    children: Vec::new(),
                    lookup_cost: 0,
                    issues: vec![Issue {
                        code: "INCLUDE_NO_SPF".to_owned(),
                        severity: Severity::Error,
                        message: format!(
                            "Included domain '{target_lower}' has no v=spf1 TXT record (void lookup)."
                        ),
                    }],
                });
            }

            ctx.reachable_domains.insert(target_lower.clone());
            let mut node = eval_node(
                dns,
                &target_lower,
                spf_records[0].clone(),
                next_depth,
                is_effective_terminal,
                active_path,
                ctx,
            )
            .await;

            if spf_records.len() > 1 {
                node.issues.push(Issue {
                    code: "MULTIPLE_SPF_RECORDS".to_owned(),
                    severity: Severity::Error,
                    message: format!(
                        "Included domain '{target_lower}' has {} v=spf1 records (PermError).",
                        spf_records.len()
                    ),
                });
            }

            Some(node)
        }
        Err(DnsError::NxDomain | DnsError::NoData) => {
            ctx.void_lookups += 1;
            Some(SpfNode {
                domain: target_lower.clone(),
                raw: None,
                mechanisms: Vec::new(),
                children: Vec::new(),
                lookup_cost: 0,
                issues: vec![Issue {
                    code: "VOID_LOOKUP".to_owned(),
                    severity: Severity::Error,
                    message: format!(
                        "SPF target '{target_lower}' returned NXDOMAIN/NODATA (void lookup)."
                    ),
                }],
            })
        }
        Err(DnsError::LookupFailed(msg)) => Some(SpfNode {
            domain: target_lower.clone(),
            raw: None,
            mechanisms: Vec::new(),
            children: Vec::new(),
            lookup_cost: 0,
            issues: vec![Issue {
                code: "DNS_LOOKUP_FAILED".to_owned(),
                severity: Severity::Warn,
                message: format!("DNS lookup failed for '{target_lower}': {msg}"),
            }],
        }),
    }
}

fn filter_spf_records(records: Vec<String>) -> Vec<String> {
    records
        .into_iter()
        .filter(|rec| {
            let trimmed = rec.trim();
            trimmed.eq_ignore_ascii_case("v=spf1")
                || trimmed
                    .get(..7)
                    .is_some_and(|prefix| prefix.eq_ignore_ascii_case("v=spf1 "))
        })
        .collect()
}

fn split_qualifier(token: &str) -> (char, &str) {
    match token.as_bytes().first().copied() {
        Some(b'+' | b'-' | b'~' | b'?') => {
            let q = token.chars().next().unwrap_or('+');
            (q, &token[1..])
        }
        _ => ('+', token),
    }
}

fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn classify_raw_token(token: &str) -> &'static str {
    if strip_prefix_ignore_ascii_case(token, "redirect=").is_some() {
        return "redirect";
    }
    if strip_prefix_ignore_ascii_case(token, "exp=").is_some() {
        return "exp";
    }
    let (_, body) = split_qualifier(token);
    if body.eq_ignore_ascii_case("all") {
        "all"
    } else if strip_prefix_ignore_ascii_case(body, "include:").is_some() {
        "include"
    } else if strip_prefix_ignore_ascii_case(body, "ip4:").is_some() {
        "ip4"
    } else if strip_prefix_ignore_ascii_case(body, "ip6:").is_some() {
        "ip6"
    } else if body.eq_ignore_ascii_case("a")
        || strip_prefix_ignore_ascii_case(body, "a:").is_some()
        || strip_prefix_ignore_ascii_case(body, "a/").is_some()
    {
        "a"
    } else if body.eq_ignore_ascii_case("mx")
        || strip_prefix_ignore_ascii_case(body, "mx:").is_some()
        || strip_prefix_ignore_ascii_case(body, "mx/").is_some()
    {
        "mx"
    } else if body.eq_ignore_ascii_case("ptr")
        || strip_prefix_ignore_ascii_case(body, "ptr:").is_some()
    {
        "ptr"
    } else if strip_prefix_ignore_ascii_case(body, "exists:").is_some() {
        "exists"
    } else {
        "unknown"
    }
}

fn extract_domain_arg(body: &str, keyword: &str, current_domain: &str) -> String {
    let rest = strip_prefix_ignore_ascii_case(body, keyword).unwrap_or("");
    if let Some(after_colon) = rest.strip_prefix(':') {
        let domain_part = after_colon.split('/').next().unwrap_or("");
        if domain_part.is_empty() {
            current_domain.to_owned()
        } else {
            domain_part.to_ascii_lowercase()
        }
    } else {
        current_domain.to_owned()
    }
}

fn has_spf_macro(value: &str) -> bool {
    value.contains("%{")
}

fn is_valid_spf_ip4(arg: &str) -> bool {
    let (addr_part, prefix_part) = match arg.split_once('/') {
        Some((ip, p)) => (ip, Some(p)),
        None => (arg, None),
    };
    if addr_part.parse::<std::net::Ipv4Addr>().is_err() {
        return false;
    }
    match prefix_part {
        None => true,
        Some(p) => !p.is_empty() && p.parse::<u8>().is_ok_and(|n| n <= 32),
    }
}

fn is_valid_spf_ip6(arg: &str) -> bool {
    let (addr_part, prefix_part) = match arg.split_once('/') {
        Some((ip, p)) => (ip, Some(p)),
        None => (arg, None),
    };
    if addr_part.parse::<std::net::Ipv6Addr>().is_err() {
        return false;
    }
    match prefix_part {
        None => true,
        Some(p) => !p.is_empty() && p.parse::<u8>().is_ok_and(|n| n <= 128),
    }
}

/// Validates an SPF lookup target domain, permitting `_`-prefixed DNS labels (e.g. `_spf.google.com`)
/// while blocking internal/private TLDs (`.internal`, `.local`, `.corp`, `.lan`, `.arpa`, etc.).
fn validate_spf_target(target: &str) -> Result<(), &'static str> {
    const INTERNAL_TLDS: &[&str] = &[
        "local",
        "localhost",
        "internal",
        "lan",
        "arpa",
        "home",
        "corp",
        "localdomain",
        "invalid",
    ];
    let trimmed = target.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err("invalid target length");
    }
    if trimmed.parse::<std::net::IpAddr>().is_ok() {
        return Err("IP literals are not valid SPF domain targets");
    }
    if trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.contains(':')
        || trimmed.contains('@')
        || trimmed.chars().any(char::is_whitespace)
    {
        return Err("invalid characters in SPF target domain");
    }
    let labels: Vec<&str> = trimmed.split('.').collect();
    if labels.len() < 2 {
        return Err("target must be a fully qualified domain name");
    }
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("malformed DNS label");
        }
    }
    let tld = labels[labels.len() - 1].to_ascii_lowercase();
    if tld.len() < 2 || tld.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid TLD");
    }
    if INTERNAL_TLDS.contains(&tld.as_str()) {
        return Err("internal or private TLD is not allowed");
    }
    Ok(())
}

fn collect_node_issues(node: &SpfNode, out: &mut Vec<Issue>) {
    out.extend(node.issues.iter().cloned());
    for child in &node.children {
        collect_node_issues(child, out);
    }
}

fn check_mx_provider_coverage(
    mx_records: &[MxRecord],
    reachable_domains: &HashSet<String>,
    issues: &mut Vec<Issue>,
) {
    let uses_google_mx = mx_records.iter().any(|mx| {
        let host = mx.host.to_ascii_lowercase();
        host == "google.com"
            || host.ends_with(".google.com")
            || host == "googlemail.com"
            || host.ends_with(".googlemail.com")
    });
    if uses_google_mx && !reachable_domains.contains("_spf.google.com") {
        issues.push(Issue {
            code: "MISSING_MX_PROVIDER_IN_SPF".to_owned(),
            severity: Severity::Error,
            message:
                "MX points to Google Workspace, but '_spf.google.com' is missing from the SPF tree."
                    .to_owned(),
        });
    }

    let uses_m365_mx = mx_records.iter().any(|mx| {
        let host = mx.host.to_ascii_lowercase();
        host == "mail.protection.outlook.com" || host.ends_with(".mail.protection.outlook.com")
    });
    if uses_m365_mx && !reachable_domains.contains("spf.protection.outlook.com") {
        issues.push(Issue {
            code: "MISSING_MX_PROVIDER_IN_SPF".to_owned(),
            severity: Severity::Error,
            message: "MX points to Microsoft 365, but 'spf.protection.outlook.com' is missing from the SPF tree."
                .to_owned(),
        });
    }
}

fn dedup_issues(issues: &mut Vec<Issue>) {
    let mut seen = HashSet::new();
    issues.retain(|issue| seen.insert((issue.code.clone(), issue.message.clone())));
}

/// Collects all unique lowercased domains present in the SPF tree in pre-order.
pub fn collect_spf_domains(report: &SpfReport) -> Vec<String> {
    fn walk(node: &SpfNode, seen: &mut HashSet<String>, out: &mut Vec<String>) {
        let lower = node.domain.to_ascii_lowercase();
        if seen.insert(lower.clone()) {
            out.push(lower);
        }
        for child in &node.children {
            walk(child, seen, out);
        }
    }

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    if let Some(tree) = &report.tree {
        walk(tree, &mut seen, &mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::mock::MockDns;

    fn mx(host: &str) -> MxRecord {
        MxRecord {
            priority: 10,
            host: host.to_owned(),
        }
    }

    #[tokio::test]
    async fn clean_google_workspace_spf_zero_false_positives() {
        let dns = MockDns::new()
            .with_txt("example.com", vec!["v=spf1 include:_spf.google.com ~all"])
            .with_txt(
                "_spf.google.com",
                vec!["v=spf1 include:_netblocks.google.com include:_netblocks2.google.com include:_netblocks3.google.com ~all"],
            )
            .with_txt("_netblocks.google.com", vec!["v=spf1 ip4:35.190.247.0/24 ~all"])
            .with_txt("_netblocks2.google.com", vec!["v=spf1 ip6:2001:4860:4000::/36 ~all"])
            .with_txt("_netblocks3.google.com", vec!["v=spf1 ip4:172.217.0.0/19 ~all"]);

        let report = analyze_spf(&dns, "example.com", &[mx("aspmx.l.google.com")]).await;
        assert_eq!(report.records_found, 1);
        assert_eq!(report.total_lookups, 4);
        assert_eq!(report.void_lookups, 0);
        assert_eq!(report.all_qualifier.as_deref(), Some("~all"));
        assert!(
            report.issues.is_empty(),
            "unexpected issues: {:?}",
            report.issues
        );
        assert_eq!(report.tree.as_ref().unwrap().lookup_cost, 4);
    }

    #[tokio::test]
    async fn dead_mechanisms_after_all_are_marked_unreachable() {
        let dns = MockDns::new().with_txt(
            "example.com",
            vec!["v=spf1 ip4:198.51.100.1 -all include:mailsenders.netsuite.com ~all"],
        );

        let report = analyze_spf(&dns, "example.com", &[mx("mx.example.com")]).await;
        assert_eq!(report.total_lookups, 0);
        assert_eq!(report.all_qualifier.as_deref(), Some("-all"));
        assert_eq!(dns.query_count(), 1); // dead include must not be queried

        let tree = report.tree.as_ref().unwrap();
        assert_eq!(tree.mechanisms.len(), 4);
        assert!(!tree.mechanisms[1].unreachable);
        assert!(tree.mechanisms[2].unreachable);
        assert_eq!(tree.mechanisms[2].cost, 0);
        assert!(tree.mechanisms[3].unreachable);
        assert!(report.issues.iter().any(|i| i.code == "DEAD_AFTER_ALL"));
    }

    #[tokio::test]
    async fn lookup_limit_exceeded_at_11_lookups() {
        let mut dns = MockDns::new().with_txt(
            "example.com",
            vec![
                "v=spf1 include:s1.test include:s2.test include:s3.test include:s4.test include:s5.test include:s6.test include:s7.test include:s8.test include:s9.test include:s10.test include:s11.test ~all",
            ],
        );
        for i in 1..=11 {
            dns = dns.with_txt(&format!("s{i}.test"), vec!["v=spf1 ip4:203.0.113.1 ~all"]);
        }

        let report = analyze_spf(&dns, "example.com", &[mx("mx.example.com")]).await;
        assert_eq!(report.total_lookups, 11);
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.code == "LOOKUP_LIMIT_EXCEEDED" && i.severity == Severity::Error)
        );
        assert!(
            report
                .tree
                .as_ref()
                .unwrap()
                .issues
                .iter()
                .any(|i| i.code == "LOOKUP_LIMIT_EXCEEDED" && i.severity == Severity::Error)
        );
    }

    #[tokio::test]
    async fn lookup_cliff_at_9_and_10_lookups() {
        for count in [9_usize, 10] {
            let includes: Vec<String> = (1..=count).map(|i| format!("include:s{i}.test")).collect();
            let root_spf = format!("v=spf1 {} -all", includes.join(" "));
            let mut dns = MockDns::new().with_txt("example.com", vec![&root_spf]);
            for i in 1..=count {
                dns = dns.with_txt(&format!("s{i}.test"), vec!["v=spf1 ip4:203.0.113.1 -all"]);
            }

            let report = analyze_spf(&dns, "example.com", &[mx("mx.example.com")]).await;
            assert_eq!(report.total_lookups, count);
            assert!(
                report
                    .issues
                    .iter()
                    .any(|i| i.code == "LOOKUP_CLIFF" && i.severity == Severity::Warn)
            );
            assert!(
                report
                    .tree
                    .as_ref()
                    .unwrap()
                    .issues
                    .iter()
                    .any(|i| i.code == "LOOKUP_CLIFF" && i.severity == Severity::Warn)
            );
            assert!(
                !report
                    .issues
                    .iter()
                    .any(|i| i.code == "LOOKUP_LIMIT_EXCEEDED")
            );
        }
    }

    #[tokio::test]
    async fn circular_include_is_detected_and_terminates() {
        let dns = MockDns::new()
            .with_txt("a.example", vec!["v=spf1 include:b.example -all"])
            .with_txt("b.example", vec!["v=spf1 include:a.example -all"]);

        let report = analyze_spf(&dns, "a.example", &[mx("mx.a.example")]).await;
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.code == "CIRCULAR_INCLUDE" && i.severity == Severity::Error)
        );
    }

    #[tokio::test]
    async fn diamond_include_is_not_flagged_as_cycle() {
        let dns = MockDns::new()
            .with_txt(
                "root.example",
                vec!["v=spf1 include:a.example include:b.example -all"],
            )
            .with_txt("a.example", vec!["v=spf1 include:shared.example -all"])
            .with_txt("b.example", vec!["v=spf1 include:shared.example -all"])
            .with_txt("shared.example", vec!["v=spf1 ip4:203.0.113.10 -all"]);

        let report = analyze_spf(&dns, "root.example", &[mx("mx.root.example")]).await;
        assert_eq!(report.total_lookups, 4);
        assert!(
            !report.issues.iter().any(|i| i.code == "CIRCULAR_INCLUDE"),
            "diamond include falsely flagged: {:?}",
            report.issues
        );
    }

    #[tokio::test]
    async fn multiple_spf_records_is_permerror() {
        let dns = MockDns::new().with_txt(
            "example.com",
            vec![
                "v=spf1 include:_spf.google.com ~all",
                "v=spf1 ip4:198.51.100.2 -all",
                "google-site-verification=abc",
            ],
        );

        let report = analyze_spf(&dns, "example.com", &[mx("mx.example.com")]).await;
        assert_eq!(report.records_found, 2);
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.code == "MULTIPLE_SPF_RECORDS" && i.severity == Severity::Error)
        );
    }

    #[tokio::test]
    async fn missing_google_and_m365_spf_for_mx_provider() {
        let google_dns =
            MockDns::new().with_txt("example.com", vec!["v=spf1 ip4:203.0.113.5 ~all"]);
        let google_report =
            analyze_spf(&google_dns, "example.com", &[mx("alt1.aspmx.l.google.com")]).await;
        assert!(
            google_report
                .issues
                .iter()
                .any(|i| i.code == "MISSING_MX_PROVIDER_IN_SPF" && i.severity == Severity::Error)
        );

        let m365_dns = MockDns::new().with_txt("example.com", vec!["v=spf1 ip4:203.0.113.5 ~all"]);
        let m365_report = analyze_spf(
            &m365_dns,
            "example.com",
            &[mx("example-com.mail.protection.outlook.com")],
        )
        .await;
        assert!(
            m365_report
                .issues
                .iter()
                .any(|i| i.code == "MISSING_MX_PROVIDER_IN_SPF" && i.severity == Severity::Error)
        );
    }

    #[tokio::test]
    async fn parked_domain_without_mx() {
        let clean_dns = MockDns::new().with_txt("parked.test", vec!["v=spf1 -all"]);
        let clean = analyze_spf(&clean_dns, "parked.test", &[]).await;
        assert!(clean.issues.is_empty());

        let missing_dns = MockDns::new().with_txt_err("parked.test", DnsError::NoData);
        let missing = analyze_spf(&missing_dns, "parked.test", &[]).await;
        assert!(
            missing
                .issues
                .iter()
                .any(|i| i.code == "PARKED_NO_SPF" && i.severity == Severity::Warn)
        );
    }

    #[tokio::test]
    async fn plus_all_and_ptr_deprecated() {
        let dns = MockDns::new().with_txt("bad.test", vec!["v=spf1 ptr +all"]);
        let report = analyze_spf(&dns, "bad.test", &[mx("mx.bad.test")]).await;
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.code == "PTR_DEPRECATED" && i.severity == Severity::Warn)
        );
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.code == "PLUS_ALL" && i.severity == Severity::Error)
        );
    }

    #[tokio::test]
    async fn void_lookups_exceeding_two_triggers_error() {
        let dns = MockDns::new()
            .with_txt(
                "example.com",
                vec!["v=spf1 include:missing1.test include:missing2.test a:missing3.test -all"],
            )
            .with_txt_err("missing1.test", DnsError::NxDomain)
            .with_txt_err("missing2.test", DnsError::NoData)
            .with_ips_err("missing3.test", DnsError::NxDomain);

        let report = analyze_spf(&dns, "example.com", &[mx("mx.example.com")]).await;
        assert_eq!(report.void_lookups, 3);
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.code == "VOID_LOOKUP_LIMIT_EXCEEDED" && i.severity == Severity::Error)
        );
    }

    #[tokio::test]
    async fn redirect_modifier_expands_target_and_counts_lookup() {
        let dns = MockDns::new()
            .with_txt("example.com", vec!["v=spf1 redirect=_spf.vendor.test"])
            .with_txt("_spf.vendor.test", vec!["v=spf1 ip4:203.0.113.42 -all"]);

        let report = analyze_spf(&dns, "example.com", &[mx("mx.example.com")]).await;
        assert_eq!(report.total_lookups, 1);
        assert_eq!(report.all_qualifier.as_deref(), Some("-all"));
        assert!(report.issues.is_empty(), "unexpected: {:?}", report.issues);
        assert_eq!(report.tree.as_ref().unwrap().children.len(), 1);
    }

    #[tokio::test]
    async fn hard_query_budget_caps_dns_queries_at_25() {
        // Build a deep/wide chain exceeding 25 includes.
        let includes: Vec<String> = (1..=30).map(|i| format!("include:n{i}.test")).collect();
        let root_spf = format!("v=spf1 {} -all", includes.join(" "));
        let mut dns = MockDns::new().with_txt("example.com", vec![&root_spf]);
        for i in 1..=30 {
            dns = dns.with_txt(&format!("n{i}.test"), vec!["v=spf1 ip4:203.0.113.1 -all"]);
        }

        let report = analyze_spf(&dns, "example.com", &[mx("mx.example.com")]).await;
        assert!(dns.query_count() <= MAX_TOTAL_DNS_QUERIES);
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.code == "QUERY_BUDGET_EXCEEDED")
        );
    }

    #[tokio::test]
    async fn collect_spf_domains_returns_unique_preorder_domains() {
        let dns = MockDns::new()
            .with_txt(
                "example.com",
                vec!["v=spf1 include:_spf.google.com include:servers.mcsv.net ~all"],
            )
            .with_txt("_spf.google.com", vec!["v=spf1 ip4:35.190.247.0/24 ~all"])
            .with_txt("servers.mcsv.net", vec!["v=spf1 ip4:205.201.128.0/20 ~all"]);

        let report = analyze_spf(&dns, "example.com", &[mx("aspmx.l.google.com")]).await;
        assert_eq!(
            collect_spf_domains(&report),
            vec![
                "example.com".to_owned(),
                "_spf.google.com".to_owned(),
                "servers.mcsv.net".to_owned()
            ]
        );
    }

    #[tokio::test]
    async fn unknown_mechanism_is_permerror() {
        let dns = MockDns::new()
            .with_txt(
                "example.com",
                vec!["v=spf1 include:_spf.google.com -all, include:customer-spf.webshipper.com"],
            )
            .with_txt("_spf.google.com", vec!["v=spf1 ip4:35.190.247.0/24 ~all"]);

        let report = analyze_spf(&dns, "example.com", &[mx("aspmx.l.google.com")]).await;
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.code == "UNKNOWN_MECHANISM" && i.severity == Severity::Error),
            "expected UNKNOWN_MECHANISM Error in {:?}",
            report.issues
        );
    }

    #[tokio::test]
    async fn neutral_all_in_include_is_ignored_while_root_and_plus_all_flag() {
        // Child include with ?all should not trigger NEUTRAL_ALL on parent.
        let dns_include_neutral = MockDns::new()
            .with_txt("example.com", vec!["v=spf1 include:_spf-eu.ionos.com ~all"])
            .with_txt("_spf-eu.ionos.com", vec!["v=spf1 ip4:212.227.15.0/24 ?all"]);
        let r1 = analyze_spf(&dns_include_neutral, "example.com", &[mx("mx.example.com")]).await;
        assert!(
            !r1.issues.iter().any(|i| i.code == "NEUTRAL_ALL"),
            "unexpected NEUTRAL_ALL for included ?all: {:?}",
            r1.issues
        );

        // Root ?all must still trigger NEUTRAL_ALL.
        let dns_root_neutral = MockDns::new().with_txt("example.com", vec!["v=spf1 ?all"]);
        let r2 = analyze_spf(&dns_root_neutral, "example.com", &[mx("mx.example.com")]).await;
        assert!(
            r2.issues
                .iter()
                .any(|i| i.code == "NEUTRAL_ALL" && i.severity == Severity::Warn)
        );

        // Child include with +all must still trigger PLUS_ALL Error.
        let dns_include_plus = MockDns::new()
            .with_txt("example.com", vec!["v=spf1 include:bad.test ~all"])
            .with_txt("bad.test", vec!["v=spf1 +all"]);
        let r3 = analyze_spf(&dns_include_plus, "example.com", &[mx("mx.example.com")]).await;
        assert!(
            r3.issues
                .iter()
                .any(|i| i.code == "PLUS_ALL" && i.severity == Severity::Error)
        );
    }

    #[tokio::test]
    async fn validates_ip4_ip6_syntax_blocks_internal_targets_and_counts_exists_void() {
        let dns = MockDns::new()
            .with_txt(
                "example.com",
                vec![
                    "v=spf1 ip4:not-an-ip ip6:2001:db8::/129 include:secret.internal exists:void1.test exists:void2.test exists:void3.test ~all",
                ],
            )
            .with_txt("secret.internal", vec!["v=spf1 ip4:10.0.0.1 -all"]);

        let report = analyze_spf(&dns, "example.com", &[mx("mx.example.com")]).await;
        assert_eq!(
            report
                .issues
                .iter()
                .filter(|i| i.code == "INVALID_SPF_IP" && i.severity == Severity::Error)
                .count(),
            2
        );
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.code == "SPF_DISALLOWED_TARGET" && i.severity == Severity::Warn)
        );
        assert!(
            !report
                .tree
                .as_ref()
                .unwrap()
                .children
                .iter()
                .any(|c| c.domain == "secret.internal"),
            "internal TLD must never be queried or returned in SPF tree"
        );
        assert_eq!(report.void_lookups, 3);
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.code == "VOID_LOOKUP_LIMIT_EXCEEDED" && i.severity == Severity::Error)
        );
    }
}

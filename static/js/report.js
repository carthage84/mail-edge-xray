// Safe DOM report renderer (cards, lookup meter, Minimal Fix Patch, Markdown export).

import { createRfcLink, getRfcRef } from "./rfcs.js";

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "className") {
      node.className = v;
    } else if (k === "hidden") {
      node.hidden = Boolean(v);
    } else if (v !== null && v !== undefined) {
      node.setAttribute(k, String(v));
    }
  }
  for (const child of Array.isArray(children) ? children : [children]) {
    if (child === null || child === undefined) continue;
    node.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
  }
  return node;
}

function badge(text, kind) {
  return el("span", { className: `badge badge--${kind}` }, text);
}

function kvRow(key, valueNode) {
  return el("li", { className: "kv-row" }, [
    el("span", { className: "kv-key" }, key),
    el("span", { className: "kv-val" }, valueNode),
  ]);
}

function severityKind(sev) {
  if (sev === "error") return "error";
  if (sev === "warn") return "warn";
  if (sev === "pass") return "pass";
  return "info";
}

function renderLookupMeter(spf, container) {
  container.replaceChildren();
  const lookups = spf.totalLookups ?? 0;
  const voids = spf.voidLookups ?? 0;
  const fillClass =
    lookups >= 9 ? "meter-fill--err" : lookups >= 7 ? "meter-fill--warn" : "meter-fill--ok";
  const pct = Math.min(100, Math.round((lookups / 10) * 100));

  container.appendChild(
    el("span", {}, `DNS Lookups: ${lookups} / 10`)
  );
  container.appendChild(
    el("div", { className: "meter-bar", "aria-hidden": "true" }, [
      el("div", { className: `meter-fill ${fillClass}`, style: `width: ${pct}%` }),
    ])
  );
  container.appendChild(badge(`Void: ${voids} / 2`, voids > 2 ? "error" : "info"));
  if (spf.allQualifier) {
    container.appendChild(
      badge(
        spf.allQualifier,
        spf.allQualifier === "+all" ? "error" : spf.allQualifier === "?all" ? "warn" : "pass"
      )
    );
  }
}

function formatBreakableTag(text) {
  const parts = String(text).split(/(?<=[=:@,])/).filter(Boolean);
  if (parts.length <= 1) return text;
  const frag = document.createDocumentFragment();
  parts.forEach((part, idx) => {
    frag.appendChild(document.createTextNode(part));
    if (idx < parts.length - 1) {
      frag.appendChild(document.createElement("wbr"));
    }
  });
  return frag;
}

function renderEmailCard(dns, container) {
  container.replaceChildren();
  container.appendChild(el("h3", {}, "Email Auth (MX / SPF / DKIM / DMARC)"));

  const list = el("ul", { className: "kv-list" });
  list.appendChild(kvRow("Provider", dns.detectedMailProvider || "Unknown"));

  const mxText =
    dns.mx && dns.mx.length > 0
      ? dns.mx.map((m) => `${m.priority} ${m.host}`).slice(0, 3).join(", ")
      : "None";
  list.appendChild(kvRow("MX", mxText));

  const spfHasErr = (dns.spf.issues || []).some((i) => i.severity === "error");
  const spfHasWarn = (dns.spf.issues || []).some((i) => i.severity === "warn");
  list.appendChild(
    kvRow(
      "SPF",
      dns.spf.recordsFound === 0
        ? badge("MISSING", "error")
        : spfHasErr
        ? badge(`FAIL (${dns.spf.totalLookups}/10)`, "error")
        : spfHasWarn
        ? badge(`WARN (${dns.spf.totalLookups}/10)`, "warn")
        : badge(`PASS (${dns.spf.totalLookups}/10)`, "pass")
    )
  );

  const effectiveDmarcTag =
    dns.dmarc.inheritedFrom && dns.dmarc.tags?.sp ? "sp" : "p";
  const dmarcP = dns.dmarc.tags?.[effectiveDmarcTag] || "missing";
  const dmarcVia = dns.dmarc.inheritedFrom ? ` · via ${dns.dmarc.inheritedFrom}` : "";
  const dmarcHasErr = (dns.dmarc.issues || []).some((i) => i.severity === "error");
  list.appendChild(
    kvRow(
      "DMARC",
      !dns.dmarc.found
        ? badge("MISSING", "error")
        : dmarcHasErr
        ? badge(`FAIL (${effectiveDmarcTag}=${dmarcP}${dmarcVia})`, "error")
        : dmarcP === "quarantine" || dmarcP === "reject"
        ? badge(`PASS (${effectiveDmarcTag}=${dmarcP}${dmarcVia})`, "pass")
        : badge(`${effectiveDmarcTag}=${dmarcP}${dmarcVia}`, "warn")
    )
  );

  if (dns.dmarc.found && Object.keys(dns.dmarc.tags || {}).length > 0) {
    const tagList = el("div", { className: "tag-list" });
    for (const [k, v] of Object.entries(dns.dmarc.tags)) {
      tagList.appendChild(el("span", { className: "tag-chip" }, formatBreakableTag(`${k}=${v}`)));
    }
    list.appendChild(
      el("li", { className: "kv-row kv-row--stacked" }, [
        el("span", { className: "kv-key" }, "DMARC tags"),
        tagList,
      ])
    );
  }

  const foundSelectors = (dns.dkim.probed || []).filter((d) => d.found);
  list.appendChild(
    kvRow(
      "DKIM (probed)",
      foundSelectors.length > 0
        ? badge(
            foundSelectors.map((d) => `${d.selector} (${d.type})`).join(", "),
            "pass"
          )
        : badge("None of probed", "info")
    )
  );

  const caaVia = dns.caa?.inheritedFrom ? ` · via ${dns.caa.inheritedFrom}` : "";
  list.appendChild(
    kvRow(
      "CAA",
      dns.caa?.found
        ? badge(`${dns.caa.records.length} record(s)${caaVia}`, "pass")
        : badge("Not set", "info")
    )
  );
  const stsText = dns.mtaSts?.found
    ? dns.mtaSts.policyMode
      ? `STS (${dns.mtaSts.policyMode})`
      : "STS (TXT only)"
    : "no STS";
  list.appendChild(
    kvRow(
      "MTA-STS / TLS-RPT",
      `${stsText} · ${dns.mtaSts?.tlsRptFound ? "RPT" : "no RPT"}`
    )
  );

  container.appendChild(list);

  if (dns.dkim?.note) {
    container.appendChild(el("p", { className: "note-box" }, dns.dkim.note));
  }
}

function renderHttpCard(http, container) {
  container.replaceChildren();
  container.appendChild(el("h3", {}, "HTTP Edge, TLS & Security Headers"));

  const list = el("ul", { className: "kv-list" });
  const chainSummary =
    http.redirectChain && http.redirectChain.length > 0
      ? http.redirectChain.map((h) => `${h.status}`).join(" → ")
      : "Unavailable";
  list.appendChild(kvRow("Redirect chain", chainSummary));
  list.appendChild(kvRow("www. status", http.wwwStatus ? String(http.wwwStatus) : "-"));

  if (http.tls) {
    const days = http.tls.daysRemaining;
    const tlsKind = !http.tls.valid || !http.tls.sanMatches || (days !== null && days <= 0)
      ? "error"
      : days !== null && days <= 14
      ? "warn"
      : "pass";
    const tlsText = `${http.tls.tlsVersion || "TLS"} · ${http.tls.protocol || "-"} · ${
      days ?? "?"
    }d`;
    list.appendChild(kvRow("TLS", badge(tlsText, tlsKind)));
    if (http.tls.issuer) {
      list.appendChild(kvRow("TLS Issuer", http.tls.issuer));
    }
  } else {
    list.appendChild(kvRow("TLS", badge("No HTTPS", "error")));
  }

  const sec = http.securityHeaders;
  const headerChecks = [
    ["HSTS", sec.hsts],
    ["nosniff", sec.nosniff],
    ["Frame guard", sec.frameProtection],
    ["Referrer-Policy", sec.referrerPolicy],
    ["Permissions-Policy", sec.permissionsPolicy],
  ];
  for (const [label, chk] of headerChecks) {
    list.appendChild(
      kvRow(label, chk.present ? badge("SET", "pass") : badge("MISSING", "warn"))
    );
  }

  const cdn = http.cache?.detectedCdn || "-";
  const cacheVal = http.cache?.cfCacheStatus || http.cache?.xCache || http.cache?.cacheControl || "-";
  list.appendChild(kvRow("CDN / Cache", `${cdn} · ${cacheVal}`));

  const banner = [http.serverHeaders?.server, http.serverHeaders?.xPoweredBy]
    .filter(Boolean)
    .join(" / ");
  list.appendChild(kvRow("Server / Powered", banner || "-"));

  container.appendChild(list);
}

function renderOriginAndFindingsCard(report, container) {
  container.replaceChildren();
  container.appendChild(el("h3", {}, "Origin Risk & Findings"));

  if (report.http.originLeakWarning) {
    container.appendChild(
      el("div", { className: "issue-item" }, [
        el("div", { className: "issue-item-head" }, [
          badge("WARN", "warn"),
          el("code", {}, "ORIGIN_IP_LEAK_RISK"),
        ]),
        el("div", {}, report.http.originLeakWarning),
      ])
    );
  } else {
    container.appendChild(
      el(
        "p",
        { className: "note-box" },
        report.http.cache?.detectedCdn?.includes("Cloudflare")
          ? "No origin IP leak detected in root SPF records."
          : "No Cloudflare origin-IP leak detected."
      )
    );
  }

  const allIssues = [
    ...(report.dns.issues || []),
    ...(report.dns.spf.issues || []),
    ...(report.dns.dmarc.issues || []),
    ...(report.dns.dkim?.issues || []),
    ...(report.dns.caa?.issues || []),
    ...(report.dns.mtaSts?.issues || []),
    ...(report.http.issues || []),
  ].filter((issue) => !(report.http.originLeakWarning && issue.code === "ORIGIN_IP_LEAK_RISK"));

  const rank = { error: 0, warn: 1, info: 2, pass: 3 };
  allIssues.sort((a, b) => (rank[a.severity] ?? 9) - (rank[b.severity] ?? 9));

  if (allIssues.length === 0) {
    container.appendChild(
      el("p", { className: "panel-sub" }, "All passive DNS and HTTP checks passed cleanly.")
    );
    return;
  }

  const ul = el("ul", { className: "issue-list" });
  for (const issue of allIssues) {
    const rfcLink = createRfcLink(issue.code);
    const headChildren = [
      badge(issue.severity.toUpperCase(), severityKind(issue.severity)),
      el("code", {}, issue.code),
    ];
    if (rfcLink) {
      headChildren.push(rfcLink);
    }
    ul.appendChild(
      el("li", { className: "issue-item" }, [
        el("div", { className: "issue-item-head" }, headChildren),
        el("div", {}, issue.message),
      ])
    );
  }
  container.appendChild(ul);
}

function renderFixes(fixes, container) {
  container.replaceChildren();
  if (!fixes || fixes.length === 0) {
    container.appendChild(
      el("p", { className: "panel-sub" }, "No patches required — configuration looks solid.")
    );
    return;
  }

  for (const fix of fixes) {
    const copyBtn = el(
      "button",
      { type: "button", className: "btn btn--ghost btn--small" },
      "Copy"
    );
    copyBtn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(fix.snippet);
        copyBtn.textContent = "Copied!";
        setTimeout(() => {
          copyBtn.textContent = "Copy";
        }, 1500);
      } catch {
        copyBtn.textContent = "Copy failed";
      }
    });

    const card = el("div", { className: "fix-card" }, [
      el("div", { className: "fix-head" }, [
        el("div", { className: "fix-title" }, [
          badge(fix.severity.toUpperCase(), severityKind(fix.severity)),
          badge(fix.category.toUpperCase(), "info"),
          el("span", {}, fix.title),
        ]),
        copyBtn,
      ]),
      el("pre", { className: "fix-pre scroller" }, [el("code", {}, fix.snippet)]),
    ]);

    container.appendChild(card);
  }
}

export function renderReport(report, isDemo, refs) {
  refs.reportRoot.hidden = false;

  refs.gradeBadge.textContent = report.score.grade;
  refs.gradeBadge.className = `grade-badge grade--${report.score.grade}`;
  refs.reportDomain.textContent = report.domain;

  if (isDemo) {
    refs.modePill.textContent = "SYNTHETIC DEMO";
    refs.modePill.hidden = false;
  } else if (report.cached) {
    refs.modePill.textContent = "CACHED";
    refs.modePill.hidden = false;
  } else {
    refs.modePill.textContent = "";
    refs.modePill.hidden = true;
  }

  refs.reportMeta.textContent =
    `${report.score.errors} errors · ${report.score.warnings} warnings · ` +
    `${report.score.passed} passed · ${report.durationMs} ms`;

  renderLookupMeter(report.dns.spf, refs.spfMeter);
  renderEmailCard(report.dns, refs.cardEmail);
  renderHttpCard(report.http, refs.cardHttp);
  renderOriginAndFindingsCard(report, refs.cardOrigin);
  renderFixes(report.fixes, refs.fixesList);
}

export function buildMarkdownSummary(report) {
  const lines = [
    `# Mail & Edge X-Ray: ${report.domain} (Grade ${report.score.grade})`,
    "",
    `- **Score:** ${report.score.errors} errors, ${report.score.warnings} warnings, ${report.score.passed} passed (${report.durationMs} ms)`,
    `- **Mail Provider:** ${report.dns.detectedMailProvider}`,
    `- **SPF:** \`${report.dns.spf.raw || "missing"}\` (${report.dns.spf.totalLookups}/10 lookups, ${report.dns.spf.voidLookups}/2 void)`,
    `- **DMARC:** \`${report.dns.dmarc.raw || "missing"}\`${
      report.dns.dmarc.inheritedFrom
        ? ` (inherited from \`${report.dns.dmarc.inheritedFrom}\`)`
        : ""
    }`,
  ];

  if (report.http.tls) {
    lines.push(
      `- **TLS:** valid=${report.http.tls.valid}, days=${report.http.tls.daysRemaining ?? "?"}, version=${report.http.tls.tlsVersion || "-"}`
    );
  }
  if (report.http.cache?.detectedCdn) {
    lines.push(`- **CDN / Edge:** ${report.http.cache.detectedCdn}`);
  }
  if (report.http.originLeakWarning) {
    lines.push(`- **Origin Risk:** ${report.http.originLeakWarning}`);
  }

  const allIssues = [
    ...(report.dns.issues || []),
    ...(report.dns.spf.issues || []),
    ...(report.dns.dmarc.issues || []),
    ...(report.dns.dkim?.issues || []),
    ...(report.dns.caa?.issues || []),
    ...(report.dns.mtaSts?.issues || []),
    ...(report.http.issues || []),
  ].filter((issue) => !(report.http.originLeakWarning && issue.code === "ORIGIN_IP_LEAK_RISK"));
  if (allIssues.length > 0) {
    lines.push("", "## Findings", "");
    for (const issue of allIssues) {
      const ref = getRfcRef(issue.code);
      const rfcSuffix = ref ? ` ([${ref.label}](${ref.url}))` : "";
      lines.push(`- **[${issue.severity.toUpperCase()}] \`${issue.code}\`${rfcSuffix}:** ${issue.message}`);
    }
  }

  if (report.fixes && report.fixes.length > 0) {
    lines.push("", "## Minimal Fix Patch", "");
    for (const fix of report.fixes) {
      lines.push(`### [${fix.category.toUpperCase()}] ${fix.title}`, "```text", fix.snippet, "```", "");
    }
  }

  return lines.join("\n");
}

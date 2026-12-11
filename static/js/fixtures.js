// Synthetic demo fixtures using reserved `.test` domains (never real prospects).

export const DEMO_FIXTURES = {
  "broken-spf": {
    domain: "example-shop.test",
    scannedAt: "2026-12-10T18:00:00Z",
    cached: false,
    durationMs: 380,
    score: { grade: "D", errors: 2, warnings: 2, passed: 7 },
    dns: {
      mx: [
        { priority: 1, host: "aspmx.l.google.com" },
        { priority: 5, host: "alt1.aspmx.l.google.com" },
      ],
      detectedMailProvider: "Google Workspace",
      spf: {
        recordsFound: 1,
        raw: "v=spf1 include:_spf.google.com -all include:mailsenders.netsuite.com ~all",
        totalLookups: 4,
        voidLookups: 0,
        allQualifier: "-all",
        tree: {
          domain: "example-shop.test",
          raw: "v=spf1 include:_spf.google.com -all include:mailsenders.netsuite.com ~all",
          mechanisms: [
            { raw: "include:_spf.google.com", type: "include", cost: 1, unreachable: false },
            { raw: "-all", type: "all", cost: 0, unreachable: false },
            { raw: "include:mailsenders.netsuite.com", type: "include", cost: 0, unreachable: true },
            { raw: "~all", type: "all", cost: 0, unreachable: true },
          ],
          children: [
            {
              domain: "_spf.google.com",
              raw: "v=spf1 include:_netblocks.google.com include:_netblocks2.google.com include:_netblocks3.google.com ~all",
              mechanisms: [
                { raw: "include:_netblocks.google.com", type: "include", cost: 1, unreachable: false },
                { raw: "include:_netblocks2.google.com", type: "include", cost: 1, unreachable: false },
                { raw: "include:_netblocks3.google.com", type: "include", cost: 1, unreachable: false },
                { raw: "~all", type: "all", cost: 0, unreachable: false },
              ],
              children: [
                {
                  domain: "_netblocks.google.com",
                  raw: "v=spf1 ip4:35.190.247.0/24 ip4:64.233.160.0/19 ~all",
                  mechanisms: [
                    { raw: "ip4:35.190.247.0/24", type: "ip4", cost: 0, unreachable: false },
                    { raw: "ip4:64.233.160.0/19", type: "ip4", cost: 0, unreachable: false },
                    { raw: "~all", type: "all", cost: 0, unreachable: false },
                  ],
                  children: [],
                  lookupCost: 0,
                  issues: [],
                },
                {
                  domain: "_netblocks2.google.com",
                  raw: "v=spf1 ip6:2001:4860:4000::/36 ~all",
                  mechanisms: [
                    { raw: "ip6:2001:4860:4000::/36", type: "ip6", cost: 0, unreachable: false },
                    { raw: "~all", type: "all", cost: 0, unreachable: false },
                  ],
                  children: [],
                  lookupCost: 0,
                  issues: [],
                },
                {
                  domain: "_netblocks3.google.com",
                  raw: "v=spf1 ip4:172.217.0.0/19 ~all",
                  mechanisms: [
                    { raw: "ip4:172.217.0.0/19", type: "ip4", cost: 0, unreachable: false },
                    { raw: "~all", type: "all", cost: 0, unreachable: false },
                  ],
                  children: [],
                  lookupCost: 0,
                  issues: [],
                },
              ],
              lookupCost: 3,
              issues: [],
            },
          ],
          lookupCost: 4,
          issues: [
            {
              code: "DEAD_AFTER_ALL",
              severity: "error",
              message: "Mechanism 'include:mailsenders.netsuite.com' appears after 'all' and will never be evaluated.",
            },
          ],
        },
        issues: [
          {
            code: "DEAD_AFTER_ALL",
            severity: "error",
            message: "Mechanism 'include:mailsenders.netsuite.com' appears after 'all' and will never be evaluated.",
          },
        ],
      },
      dmarc: {
        found: true,
        recordsFound: 1,
        raw: "v=DMARC1; p=none;",
        tags: { p: "none" },
        issues: [
          {
            code: "DMARC_NONE_NO_RUA",
            severity: "warn",
            message: "DMARC policy is p=none without rua=; monitoring is enabled, but nobody receives aggregate reports.",
          },
        ],
      },
      dkim: {
        note: "DKIM selectors cannot be enumerated publicly via DNS — probed standard selectors for detected providers.",
        probed: [
          { selector: "google", found: true, type: "TXT", target: null },
          { selector: "default", found: false, type: null, target: null },
        ],
        issues: [],
      },
      caa: { found: true, records: ['0 issue "letsencrypt.org"'], issues: [] },
      mtaSts: { found: false, id: null, raw: null, tlsRptFound: false, tlsRptRaw: null, issues: [] },
      issues: [],
    },
    http: {
      redirectChain: [
        { url: "http://example-shop.test/", status: 301, location: "https://example-shop.test/" },
        { url: "https://example-shop.test/", status: 200, location: null },
      ],
      wwwStatus: 301,
      tls: {
        valid: true,
        daysRemaining: 64,
        issuer: "Let's Encrypt",
        sanMatches: true,
        protocol: "h2",
        tlsVersion: "TLSv1.3",
      },
      serverHeaders: { server: "nginx/1.18.0", xPoweredBy: null },
      securityHeaders: {
        hsts: { present: true, value: "max-age=31536000" },
        nosniff: { present: true, value: "nosniff" },
        frameProtection: { present: true, value: "SAMEORIGIN" },
        referrerPolicy: { present: true, value: "strict-origin-when-cross-origin" },
        permissionsPolicy: { present: true, value: "camera=()" },
      },
      cache: { cacheControl: "public, max-age=300", cfCacheStatus: null, detectedCdn: null, xCache: null, setsCookieOnHome: false },
      originLeakWarning: null,
      issues: [
        {
          code: "SERVER_VERSION_LEAK",
          severity: "warn",
          message: "Server header exposes software version ('nginx/1.18.0'); suppress version tokens.",
        },
      ],
    },
    fixes: [
      {
        category: "spf",
        severity: "error",
        title: "Move mechanisms placed after 'all' before a single terminal qualifier",
        snippet: "v=spf1 include:_spf.google.com include:mailsenders.netsuite.com -all",
      },
      {
        category: "dmarc",
        severity: "warn",
        title: "Add an aggregate report address (rua=) to DMARC",
        snippet: "v=DMARC1; p=none; rua=mailto:dmarc@example-shop.test; fo=1;",
      },
      {
        category: "http",
        severity: "warn",
        title: "Suppress server & runtime version banners",
        snippet: "server_tokens off;",
      },
    ],
  },

  "permerror-11": {
    domain: "overloaded-saas.test",
    scannedAt: "2026-12-10T18:00:00Z",
    cached: false,
    durationMs: 510,
    score: { grade: "C", errors: 1, warnings: 1, passed: 9 },
    dns: {
      mx: [{ priority: 1, host: "aspmx.l.google.com" }],
      detectedMailProvider: "Google Workspace",
      spf: {
        recordsFound: 1,
        raw: "v=spf1 a mx include:_spf.google.com include:sendgrid.net include:servers.mcsv.net include:spf.hubspotemail.net include:spf.zendesk.com ~all",
        totalLookups: 11,
        voidLookups: 0,
        allQualifier: "~all",
        tree: {
          domain: "overloaded-saas.test",
          raw: "v=spf1 a mx include:_spf.google.com include:sendgrid.net include:servers.mcsv.net include:spf.hubspotemail.net include:spf.zendesk.com ~all",
          mechanisms: [
            { raw: "a", type: "a", cost: 1, unreachable: false },
            { raw: "mx", type: "mx", cost: 1, unreachable: false },
            { raw: "include:_spf.google.com", type: "include", cost: 1, unreachable: false },
            { raw: "include:sendgrid.net", type: "include", cost: 1, unreachable: false },
            { raw: "include:servers.mcsv.net", type: "include", cost: 1, unreachable: false },
            { raw: "include:spf.hubspotemail.net", type: "include", cost: 1, unreachable: false },
            { raw: "include:spf.zendesk.com", type: "include", cost: 1, unreachable: false },
            { raw: "~all", type: "all", cost: 0, unreachable: false },
          ],
          children: [
            { domain: "_spf.google.com", raw: "v=spf1 include:_netblocks.google.com include:_netblocks2.google.com include:_netblocks3.google.com ~all", mechanisms: [], children: [], lookupCost: 3, issues: [] },
            { domain: "sendgrid.net", raw: "v=spf1 ip4:167.89.0.0/17 ~all", mechanisms: [{ raw: "ip4:167.89.0.0/17", type: "ip4", cost: 0, unreachable: false }], children: [], lookupCost: 0, issues: [] },
            { domain: "servers.mcsv.net", raw: "v=spf1 include:spf1.mcsv.net ~all", mechanisms: [{ raw: "include:spf1.mcsv.net", type: "include", cost: 1, unreachable: false }], children: [], lookupCost: 1, issues: [] },
            { domain: "spf.hubspotemail.net", raw: "v=spf1 ip4:54.174.52.0/24 ~all", mechanisms: [{ raw: "ip4:54.174.52.0/24", type: "ip4", cost: 0, unreachable: false }], children: [], lookupCost: 0, issues: [] },
            { domain: "spf.zendesk.com", raw: "v=spf1 ip4:192.161.144.0/20 ~all", mechanisms: [{ raw: "ip4:192.161.144.0/20", type: "ip4", cost: 0, unreachable: false }], children: [], lookupCost: 0, issues: [] },
          ],
          lookupCost: 11,
          issues: [],
        },
        issues: [
          {
            code: "LOOKUP_LIMIT_EXCEEDED",
            severity: "error",
            message: "SPF requires 11 DNS lookups, exceeding the RFC 7208 limit of 10 (PermError).",
          },
        ],
      },
      dmarc: {
        found: true,
        recordsFound: 1,
        raw: "v=DMARC1; p=quarantine; rua=mailto:dmarc@overloaded-saas.test",
        tags: { p: "quarantine", rua: "mailto:dmarc@overloaded-saas.test" },
        issues: [],
      },
      dkim: {
        note: "DKIM selectors cannot be enumerated publicly via DNS — probed standard selectors for detected providers.",
        probed: [
          { selector: "google", found: true, type: "TXT", target: null },
          { selector: "s1", found: true, type: "CNAME", target: "s1.domainkey.u1234.wl.sendgrid.net" },
        ],
        issues: [],
      },
      caa: { found: true, records: ['0 issue "letsencrypt.org"'], issues: [] },
      mtaSts: { found: true, id: "20261210", raw: "v=STSv1; id=20261210", tlsRptFound: true, tlsRptRaw: "v=TLSRPTv1; rua=mailto:tls@overloaded-saas.test", issues: [] },
      issues: [],
    },
    http: {
      redirectChain: [
        { url: "http://overloaded-saas.test/", status: 301, location: "https://overloaded-saas.test/" },
        { url: "https://overloaded-saas.test/", status: 200, location: null },
      ],
      wwwStatus: 301,
      tls: { valid: true, daysRemaining: 72, issuer: "Let's Encrypt", sanMatches: true, protocol: "h2", tlsVersion: "TLSv1.3" },
      serverHeaders: { server: "cloudflare", xPoweredBy: null },
      securityHeaders: {
        hsts: { present: true, value: "max-age=31536000" },
        nosniff: { present: true, value: "nosniff" },
        frameProtection: { present: true, value: "CSP frame-ancestors" },
        referrerPolicy: { present: true, value: "strict-origin-when-cross-origin" },
        permissionsPolicy: { present: false, value: null },
      },
      cache: { cacheControl: "public, max-age=600", cfCacheStatus: "HIT", detectedCdn: "Cloudflare", xCache: null, setsCookieOnHome: false },
      originLeakWarning: null,
      issues: [
        { code: "MISSING_PERMISSIONS_POLICY", severity: "warn", message: "Missing Permissions-Policy header." },
      ],
    },
    fixes: [
      {
        category: "spf",
        severity: "error",
        title: "Reduce SPF DNS lookup count (limit: 10)",
        snippet: "; Heaviest includes: _spf.google.com (4 lookups), servers.mcsv.net (2 lookups)\n; Remove unused senders or flatten static IP ranges.",
      },
      {
        category: "http",
        severity: "warn",
        title: "Add missing HTTP security headers (nginx)",
        snippet: 'add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;',
      },
    ],
  },

  "missing-google": {
    domain: "agency-studio.test",
    scannedAt: "2026-12-10T18:00:00Z",
    cached: false,
    durationMs: 410,
    score: { grade: "F", errors: 3, warnings: 4, passed: 4 },
    dns: {
      mx: [{ priority: 1, host: "aspmx.l.google.com" }],
      detectedMailProvider: "Google Workspace",
      spf: {
        recordsFound: 1,
        raw: "v=spf1 ip4:203.0.113.42 ~all",
        totalLookups: 0,
        voidLookups: 0,
        allQualifier: "~all",
        tree: {
          domain: "agency-studio.test",
          raw: "v=spf1 ip4:203.0.113.42 ~all",
          mechanisms: [
            { raw: "ip4:203.0.113.42", type: "ip4", cost: 0, unreachable: false },
            { raw: "~all", type: "all", cost: 0, unreachable: false },
          ],
          children: [],
          lookupCost: 0,
          issues: [],
        },
        issues: [
          {
            code: "MISSING_MX_PROVIDER_IN_SPF",
            severity: "error",
            message: "MX points to Google Workspace, but '_spf.google.com' is missing from the SPF tree.",
          },
        ],
      },
      dmarc: {
        found: false,
        recordsFound: 0,
        raw: null,
        tags: {},
        issues: [
          {
            code: "MISSING_DMARC",
            severity: "error",
            message: "No DMARC record found at _dmarc.agency-studio.test; DMARC is required by Gmail, Yahoo, and Microsoft.",
          },
        ],
      },
      dkim: {
        note: "DKIM selectors cannot be enumerated publicly via DNS — probed standard selectors for detected providers.",
        probed: [{ selector: "google", found: false, type: null, target: null }],
        issues: [],
      },
      caa: { found: false, records: [], issues: [{ code: "NO_CAA_RECORD", severity: "info", message: "No CAA record found." }] },
      mtaSts: { found: false, id: null, raw: null, tlsRptFound: false, tlsRptRaw: null, issues: [] },
      issues: [],
    },
    http: {
      redirectChain: [{ url: "http://agency-studio.test/", status: 200, location: null }],
      wwwStatus: 200,
      tls: { valid: true, daysRemaining: 45, issuer: "Google Trust Services", sanMatches: true, protocol: "h2", tlsVersion: "TLSv1.3" },
      serverHeaders: { server: "cloudflare", xPoweredBy: "PHP/8.1" },
      securityHeaders: {
        hsts: { present: false, value: null },
        nosniff: { present: false, value: null },
        frameProtection: { present: false, value: null },
        referrerPolicy: { present: false, value: null },
        permissionsPolicy: { present: false, value: null },
      },
      cache: { cacheControl: "no-store", cfCacheStatus: "DYNAMIC", detectedCdn: "Cloudflare", xCache: null, setsCookieOnHome: true },
      originLeakWarning: "Origin server IP may be visible via SPF (203.0.113.42) — verify origin firewall restricts ports 80/443 to Cloudflare IPs.",
      issues: [
        { code: "NO_HTTPS_REDIRECT", severity: "error", message: "Plain HTTP returned 200 without redirecting to HTTPS." },
        { code: "X_POWERED_BY_LEAK", severity: "warn", message: "X-Powered-By header exposes stack ('PHP/8.1')." },
        { code: "CF_COOKIE_BYPASSES_CACHE", severity: "warn", message: "Cloudflare cf-cache-status is DYNAMIC while home page sets Set-Cookie." },
        { code: "ORIGIN_IP_LEAK_RISK", severity: "warn", message: "Origin server IP may be visible via SPF (203.0.113.42)." },
      ],
    },
    fixes: [
      {
        category: "spf",
        severity: "error",
        title: "Add include:_spf.google.com to SPF for Google Workspace",
        snippet: "v=spf1 ip4:203.0.113.42 include:_spf.google.com ~all",
      },
      {
        category: "dmarc",
        severity: "error",
        title: "Publish a DMARC record at _dmarc.agency-studio.test",
        snippet: "v=DMARC1; p=none; rua=mailto:dmarc@agency-studio.test; fo=1;",
      },
      {
        category: "http",
        severity: "warn",
        title: "Add missing HTTP security headers (nginx)",
        snippet: [
          'add_header Strict-Transport-Security "max-age=31536000" always;',
          'add_header X-Content-Type-Options "nosniff" always;',
          'add_header X-Frame-Options "SAMEORIGIN" always;',
          'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
          'add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;',
        ].join("\n"),
      },
    ],
  },
};

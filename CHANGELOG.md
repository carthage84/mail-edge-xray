# Changelog

All notable changes to **Mail & Edge X-Ray** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.6] - 2026-12-14

### Security
- **Stricter HTTP `GET` Fallback:** Restricted `HEAD -> GET` fallback strictly to query-free `/` on the same organizational domain (`path == "/" && query.is_none() && same_org`), eliminating foreign `/` and same-origin non-root path (e.g. `/logout`) `GET` requests.
- **Rightmost `X-Forwarded-For` Parsing:** Used `.next_back()` on `X-Forwarded-For` when the direct peer is loopback so spoofed leftmost client headers cannot bypass rate limiting when `X-Real-IP` is absent.
- **CGNAT `systemd` Egress Filter:** Added `100.64.0.0/10` to `IPAddressDeny` in `deploy/mail-edge-xray.service`.

### Fixed
- **CAA `issuewild`-Only Detection (RFC 8659 §4.3):** Flagged CAA record sets that publish `issuewild` without `issue` (`CAA_ISSUEWILD_ONLY`), since non-wildcard certificates remain unrestricted.
- **Explicit Revoked DKIM Reporting (RFC 6376 §3.6.1):** Reported empty `p=` DKIM selectors as an explicit `DKIM_KEY_REVOKED` (`Info`) finding instead of silently treating them as absent.

## [0.1.5] - 2026-12-14

### Security
- **Self-Probe Loop & Abuse Protection:** Rejected `HEAD` (`405`), probe self-calls (`X-Mail-Edge-XRay-Probe` header / `mail-edge-xray/` User-Agent, `403`), and cross-site browser requests (`Sec-Fetch-Site: cross-site`, `403`) on `/api/scan`. Restricted HTTP `HEAD -> GET` fallback to query-free root or same-organizational-domain hops, added a bounded semaphore wait timeout (`503` fail-fast), and added an in-process per-IP rate limiter (`XRAY_RATE_LIMIT_PER_MIN`, default `30`).
- **SPF Internal DNS Protection:** Validated SPF lookup targets (`include:`, `a:`, `mx:`, `exists:`, `redirect=`) to block internal/private TLDs (`.internal`, `.local`, `.corp`, `.lan`, `.arpa`, etc.) while keeping `_`-prefixed SPF labels valid.
- **Strict CSP & Self-Hosted Fonts:** Bundled unmodified Latin variable `.woff2` fonts for Inter and Fira Code (SIL OFL 1.1, ~83 KB total, with license notices in `THIRD_PARTY_LICENSES.md` and `static/fonts/`), removed Google Fonts external requests, and added a strict `Content-Security-Policy` (`default-src 'self'`) on `/`.
- **Defense-in-Depth `systemd` Egress Filter:** Added `IPAddressDeny` for link-local and RFC 1918 / ULA ranges in `deploy/mail-edge-xray.service` while preserving `127.0.0.1` for local reverse proxies.

### Fixed
- **Audit Precision (Eliminated False Passes):**
  - **TLS Inspection:** Shared `WebPkiServerVerifier` via `LazyLock` (zero per-scan root-store cloning) wrapped with passive certificate inspection so expired, self-signed, and SAN-mismatched certificates report real `daysRemaining`, `sanMatches`, `TLS_EXPIRED`, `TLS_SAN_MISMATCH`, and `TLS_INVALID`.
  - **HTTP Headers:** Rejected `X-Frame-Options: ALLOWALL`, CSP `frame-ancestors *`/`http:`/`https:`, `Referrer-Policy: unsafe-url` (`WEAK_REFERRER_POLICY`), and empty `Permissions-Policy`.
  - **SPF, DKIM, DMARC, CAA:** Strictly parsed `ip4:`/`ip6:` syntax (`INVALID_SPF_IP`), queried non-macro `exists:` for void lookups, parsed DKIM tags instead of substring matching `p=` (and ignored revoked empty `p=`), kept first-occurrence DMARC tags with `DUPLICATE_DMARC_TAG` warnings, and flagged `iodef`-only CAA records (`CAA_NO_ISSUE_TAG`).
- **MTA-STS Policy Verification:** Added SSRF-guarded `https://mta-sts.<domain>/.well-known/mta-sts.txt` fetch (4 KB body cap) to verify actual `mode` (`enforce`, `testing`, `none`) instead of trusting `_mta-sts` TXT alone.
- **Cache Single-Flight & Subdomain Allowlist:** Replaced cache sequence `Mutex` with `AtomicU64`, added single-flight coalescing for concurrent scans of the same domain, disabled idle HTTP connection pooling per hop, and matched subdomains in `XRAY_SELF_ALLOWLIST`.

## [0.1.4] - 2026-12-14

### Added
- **DMARC & CAA Subdomain Inheritance:** Added Mozilla Public Suffix List (`psl`) lookup to support RFC 7489 §6.6.3 organizational-domain DMARC fallback (respecting `sp=` over `p=`) and RFC 8659 §3 CAA tree climbing, surfacing `inheritedFrom` in JSON, Markdown, and the web UI.
- **UI Input & Proxy Resilience:** Added client-side URL sanitization (`static/js/input.js`) so pasted URLs with schemes, userinfo, paths, or ports normalize cleanly before hitting `/api/scan`, graceful handling of HTTP `429` and non-JSON proxy responses, and `?v={{VERSION}}` asset cache-busting in `static/index.html`.

### Fixed
- **DNS UDP Truncation & TCP Fallback:** Enabled `edns0`, `try_tcp_on_error`, `num_concurrent_reqs = 1`, and an explicit TCP-only fallback resolver in `HickoryDns` so large TXT/SPF RRsets (e.g. `github.com`, `stripe.com`, `cloudflare.com`, `microsoft.com`) never fail with truncated UDP responses.
- **HTTP Probe `HEAD -> GET` Fallback:** Extended `send_header_only_request` to retry with header-only `GET` when plain-HTTP `HEAD` returns `2xx` (without redirecting) or fails with a transport error, eliminating false `NO_HTTPS_REDIRECT` findings on Apache/WAF setups.

## [0.1.3] - 2026-12-11

### Added
- **Social & SEO Assets:** Added raster `1200×630` Open Graph preview card (`static/og-image.png`), terminal-styled `static/favicon.svg`, `static/robots.txt` (`Disallow: /api/`), and canonical, Open Graph, and Twitter/X card meta tags in `static/index.html`.
- **Clickable Header Branding:** Wrapped the header brand (`>_ mail-edge-xray v{{VERSION}}`) in a link to `https://xray.badtrip.software/` with accessible focus and hover styling.

## [0.1.2] - 2026-12-11

### Fixed
- **Persisted DKIM & MX Findings:** Included `dns.issues` (`MX_LOOKUP_FAILED`) and `dns.dkim.issues` (`M365_MISSING_DKIM`) in `ScanReport`, `calculate_score`, `generate_fixes`, CLI Markdown reports, and the web UI Findings list.
- **RFC 7208 SPF Parser Precision:** Upgraded `UNKNOWN_MECHANISM` (e.g. trailing commas like `-all,`) from `Warn` to `Error` (`PermError`, RFC 7208 §4.6.1/§8.1) with automatic punctuation-typo repair in `Minimal Fix Patch`, and restricted `NEUTRAL_ALL` (`?all`) warnings to effective terminal records so included `?all` records no longer trigger false positives.
- **Batch CLI UTF-8 BOM Support:** Stripped leading `\u{feff}` BOM characters in `parse_batch_domains` so PowerShell UTF-8 files with `#` comments parse cleanly.
- **Shopify & Vercel Noise Reduction:** Excluded Shopify edge IP range `23.227.38.0/24` from `ORIGIN_IP_LEAK_RISK`, clarified that non-Cloudflare SPF IPs may be dedicated mail servers, downgraded Shopify-managed HSTS/cookie/DYNAMIC cache notices to `Info` without emitting `(nginx)` snippets, and generated `vercel.json` / Next.js / Vercel Domain fix snippets for Vercel-hosted domains.
- **DMARC `ruf=` Guidance & Tag Wrapping:** Refined `DMARC_NONE_NO_RUA` when `ruf=` is present without `rua=` to note that major providers ignore forensic (`ruf=`) reports, and improved `.tag-chip` wrapping with `<wbr>` boundaries at `=`, `:`, `@`, and `,`.
- **IPv6 SSRF Guard:** Verified `2002::/16` (6to4), `2001::/32` (Teredo), and `fec0::/10` (deprecated site-local) remain blocked and covered by unit tests.

## [0.1.1] - 2026-12-10

### Added
- **Dynamic Version Exposure:** Inject `Cargo.toml` package version (`env!("CARGO_PKG_VERSION")`) into the UI `.brand-tag` badge and `/healthz` JSON response.

### Fixed
- **DKIM Wildcard CNAME False Positives:** Require a valid DKIM TXT record (`v=DKIM1` / `p=`) alongside CNAME hits when probing selectors, eliminating false positives from wildcard CNAMEs and flagging dangling/unactivated selector CNAMEs.
- **SPF Root Node Status:** Attach root-level SPF issues (`LOOKUP_LIMIT_EXCEEDED`, `LOOKUP_CLIFF`, `MISSING_MX_PROVIDER_IN_SPF`) to the root SPF tree node so the SVG root box color and node inspector reflect root-level errors.
- **IPv6 SSRF Hardening:** Block 6to4 (`2002::/16`), Teredo (`2001::/32`), and deprecated site-local (`fec0::/10`) IPv6 ranges in `net_guard`.
- **UI & SVG Polish:** Restored sequential section numbering (`1.` / `2.` / `3.`), widened SVG SPF nodes (`NODE_W = 268`) to avoid label truncation, synchronously cleared the `SYNTHETIC DEMO` badge on live scan start, deduplicated `ORIGIN_IP_LEAK_RISK` findings, prevented mid-word breaks on DMARC tags, and added `[hidden] { display: none !important; }` so hidden pills do not render empty frames.
- **Deployment:** Updated `deploy/nginx-xray.conf.example` to use the modern `http2 on;` directive instead of deprecated `listen ... http2`.

## [0.1.0] - 2026-12-10

### Added
- **Recursive SPF Lookup Tree (RFC 7208):** Full `include:` and `redirect=` expansion with cycle detection, `10`-lookup limit (`LOOKUP_CLIFF` warning at 9–10), `2`-void-lookup limit, `DEAD_AFTER_ALL` detection, `MULTIPLE_SPF_RECORDS`, `PLUS_ALL`, `PTR_DEPRECATED`, and `MX` provider cross-checks.
- **Email Authentication & Transport DNS:** `MX` provider fingerprinting (including RFC 7505 Null MX), `DMARC` (`_dmarc`) tag/policy auditor, context-aware concurrent `DKIM` selector probing, `CAA`, `MTA-STS`, and `TLS-RPT`.
- **HTTP Edge, TLS, Cache & Origin-IP Leak Auditor:** Redirect walker (`<= 5` hops), pinned-IP `rustls` + `aws-lc-rs` + `x509-parser` TLS inspection (`TLSv1.3`/`TLSv1.2`, SAN, expiry, ALPN), 5 core security headers, cookie flag checks, universal CDN detection, and passive Cloudflare origin-IP leak detection via SPF.
- **SSRF & DNS Rebinding Protection:** Strict ASCII/IDN FQDN validation, non-global IPv4/IPv6/`::ffff:0:0/96` IP filtering, per-hop IP pinning, and header-only HTTP reads.
- **Minimal Fix Patch, CLI & Web UI:** `A`–`F` scoring, copy-pasteable DNS/`nginx` patches, `clap` CLI (`serve`, `scan`, `batch`), Axum server with `rust-embed`, interactive inline SVG SPF tree, 3 synthetic `.test` demo fixtures, clickable IETF RFC reference links, Markdown export, and `@media print` PDF support.
- **Deployment & CI/CD:** Hardened `systemd` unit, anonymized `nginx` reverse-proxy example, and GitHub Actions CI + static Linux `musl` release pipeline.

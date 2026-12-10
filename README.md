# Mail & Edge X-Ray

Passive, fast, and visual **DNS / SPF Lookup Graph**, **Email Authentication** (`MX`, `DKIM`, `DMARC`), and **HTTP Edge & Security Header Auditor** built in Rust.

## Features

- **Recursive SPF Graph (RFC 7208):** Builds an interactive SVG lookup tree, tracks the 10-DNS-lookup and 2-void-lookup limits, detects circular `include` loops, flags dead mechanisms after `all`, and cross-checks MX providers against SPF.
- **Email Authentication Audit:** Detects mail providers from `MX` records, validates `DMARC` tags and policy posture, and passively probes standard `DKIM` selectors for detected providers.
- **HTTP Edge, TLS & Cache Audit:** Traces redirect chains, inspects TLS certificate validity and SAN coverage, audits core security headers (`HSTS`, `X-Content-Type-Options`, `X-Frame-Options` / `CSP frame-ancestors`, `Referrer-Policy`, `Permissions-Policy`), checks edge cache behavior, and detects potential origin IP leaks behind Cloudflare.
- **SSRF-Safe by Design:** Strict FQDN validation, full IPv4/IPv6/IPv4-mapped non-global IP filtering, IP pinning per redirect hop, and header-only HTTP reads.
- **Single Binary + CLI Batch Mode:** Serves the embedded vanilla JS/SVG UI and JSON API (`GET /api/scan?domain=...`), or runs in CLI / `--batch` mode for fast passive audits.

## License

[MIT](LICENSE) — Copyright (c) 2026 Tomasz Urban (BadTrip Software).

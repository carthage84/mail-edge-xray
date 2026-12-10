# Changelog

All notable changes to **Mail & Edge X-Ray** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-10

### Added
- **Recursive SPF Lookup Tree (RFC 7208):** Full `include:` and `redirect=` expansion with cycle detection, `10`-lookup limit (`LOOKUP_CLIFF` warning at 9–10), `2`-void-lookup limit, `DEAD_AFTER_ALL` detection, `MULTIPLE_SPF_RECORDS`, `PLUS_ALL`, `PTR_DEPRECATED`, and `MX` provider cross-checks.
- **Email Authentication & Transport DNS:** `MX` provider fingerprinting (including RFC 7505 Null MX), `DMARC` (`_dmarc`) tag/policy auditor, context-aware concurrent `DKIM` selector probing, `CAA`, `MTA-STS`, and `TLS-RPT`.
- **HTTP Edge, TLS, Cache & Origin-IP Leak Auditor:** Redirect walker (`<= 5` hops), pinned-IP `rustls` + `aws-lc-rs` + `x509-parser` TLS inspection (`TLSv1.3`/`TLSv1.2`, SAN, expiry, ALPN), 5 core security headers, cookie flag checks, universal CDN detection, and passive Cloudflare origin-IP leak detection via SPF.
- **SSRF & DNS Rebinding Protection:** Strict ASCII/IDN FQDN validation, non-global IPv4/IPv6/`::ffff:0:0/96` IP filtering, per-hop IP pinning, and header-only HTTP reads.
- **Minimal Fix Patch, CLI & Web UI:** `A`–`F` scoring, copy-pasteable DNS/`nginx` patches, `clap` CLI (`serve`, `scan`, `batch`), Axum server with `rust-embed`, interactive inline SVG SPF tree, 3 synthetic `.test` demo fixtures, clickable IETF RFC reference links, Markdown export, and `@media print` PDF support.
- **Deployment & CI/CD:** Hardened `systemd` unit, anonymized `nginx` reverse-proxy example, and GitHub Actions CI + static Linux `musl` release pipeline.

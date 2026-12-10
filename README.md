# Mail & Edge X-Ray

Fast, passive, and visual **DNS / SPF Lookup Tree**, **Email Authentication** (`MX`, `SPF`, `DKIM`, `DMARC`, `CAA`, `MTA-STS`, `TLS-RPT`), and **HTTP Edge / TLS / Security Header & Origin-Leak Auditor** written in Rust.

Ships as a **single zero-runtime-dependency binary** (Axum API + embedded vanilla JS/SVG UI via `rust-embed`) with a concurrent **CLI & batch mode**.

---

## Features

- **Interactive SPF Lookup Tree ([RFC 7208](https://datatracker.ietf.org/doc/html/rfc7208)):**
  - Recursive `include:` and `redirect=` expansion with cycle detection, `10` DNS-lookup limit, `2` void-lookup limit, and a hard `25`-query cap.
  - Flags `DEAD_AFTER_ALL` mechanisms (rendered as strikethrough `UNREACHABLE` branches), `MULTIPLE_SPF_RECORDS`, `LOOKUP_CLIFF` (9–10 lookups), `PLUS_ALL`, `PTR_DEPRECATED`, and missing Google/Microsoft 365 SPF includes relative to `MX`.
  - Zero false positives on `~all` when paired with enforced DMARC.
- **Email Auth & Transport DNS:**
  - `MX` provider fingerprinting (Google Workspace, Microsoft 365, Proton Mail, Fastmail, Zoho, Mimecast, Proofpoint, Cloudflare Email Routing, Null MX [RFC 7505](https://datatracker.ietf.org/doc/html/rfc7505)).
  - `DMARC` (`_dmarc.<domain>`) policy & tag audit ([RFC 7489](https://datatracker.ietf.org/doc/html/rfc7489)).
  - Concurrent passive `DKIM` selector probing tailored to detected MX providers and ESPs found in SPF ([RFC 6376](https://datatracker.ietf.org/doc/html/rfc6376)), with an honest disclosure note.
  - `CAA` ([RFC 8659](https://datatracker.ietf.org/doc/html/rfc8659)), `MTA-STS` ([RFC 8461](https://datatracker.ietf.org/doc/html/rfc8461)), and `TLS-RPT` ([RFC 8460](https://datatracker.ietf.org/doc/html/rfc8460)).
- **HTTP Edge, TLS, Cache & Origin-IP Leak Audit:**
  - Redirect chain walker (`http://` → `https://`, `301`/`308` vs `302`/`307`, double hops, canonical `apex` vs `www`).
  - Direct pinned-IP TLS handshake (`rustls` + `aws-lc-rs` + `x509-parser`) checking validity, expiry, SAN match, TLS version (`TLSv1.3` / `TLSv1.2`), and ALPN (`h2` / `h3`).
  - 5 core security headers (`Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options` / `CSP frame-ancestors`, `Referrer-Policy`, `Permissions-Policy`), server/runtime banner leaks, cookie flags (`Secure`, `HttpOnly`, `SameSite`), universal CDN detection, and passive Cloudflare origin-IP leak detection via SPF.
- **Minimal Fix Patch & Export:**
  - Generates minimal, copy-pasteable DNS records and `nginx` snippets only for actual findings, plus `Copy Markdown Summary`, `Print / Save PDF`, and `?d=<domain>` share links.

---

## Quick Start

### 1. Run the Web UI & API Server

```sh
cargo run -- serve
# Listening on http://127.0.0.1:8787
```

Open `http://127.0.0.1:8787/` in your browser. Use the 4 built-in presets (including 3 offline synthetic `.test` demos) or enter any public domain.

### 2. Run Single-Domain CLI Audit

```sh
cargo run -- scan badtrip.software
cargo run -- scan badtrip.software --format markdown
cargo run -- scan badtrip.software --format json --no-cache
```

### 3. Run Concurrent Batch Audit

Create a `domains.txt` file (one domain per line, `#` comments allowed):

```sh
cargo run -- batch domains.txt --concurrency 6
cargo run -- batch domains.txt --format json > results.ndjson
```

---

## Architecture

```text
src/
├── config.rs        # Environment configuration (XRAY_*)
├── domain.rs        # Strict ASCII/IDN FQDN validator & reserved TLD blocklist
├── net_guard.rs     # Non-global IPv4/IPv6/::ffff:0:0/96 SSRF filter
├── model.rs         # CamelCase JSON API contract structs
├── dns/
│   ├── mod.rs       # Async DnsLookup trait + HickoryDns (1.1.1.1 / 8.8.8.8) + MockDns
│   ├── spf.rs       # Recursive RFC 7208 SPF parser & tree builder
│   ├── mx.rs        # MX lookup & provider fingerprinting
│   ├── dmarc.rs     # _dmarc parser & policy validator
│   ├── dkim.rs      # Passive concurrent DKIM selector prober
│   └── transport.rs # CAA, MTA-STS, TLS-RPT checks
├── http_probe/
│   ├── mod.rs       # SSRF-safe redirect walker (<=5 hops, IP pinning, HEAD->GET)
│   ├── tls.rs       # Pinned-IP rustls + X.509 certificate inspector
│   └── audit.rs     # Security headers, cookies, CDN/cache, origin-leak auditor
├── fixes.rs         # A-F grade calculator & Minimal Fix Patch generator
├── cache.rs         # In-memory LRU+TTL cache & concurrency semaphore
├── scanner.rs       # 3-wave concurrent scan orchestrator
├── cli.rs           # clap CLI (serve, scan, batch) & Markdown formatter
└── server.rs        # Axum HTTP server + rust-embed static asset handler
static/              # Vanilla HTML/CSS/ES-modules + inline SVG SPF graph
deploy/              # Hardened systemd unit & nginx reverse-proxy templates
```

---

## Configuration

All settings are optional and configured via environment variables (see [`.env.example`](.env.example)):

| Variable | Default | Description |
| :--- | :--- | :--- |
| `XRAY_BIND` | `127.0.0.1:8787` | HTTP server bind address |
| `XRAY_BLOCKED_IPS` | *(empty)* | Comma-separated public IPs blocked from outbound HTTP probes (set to your VPS IP to prevent loops) |
| `XRAY_SELF_ALLOWLIST` | *(empty)* | Comma-separated domains permitted to resolve to `XRAY_BLOCKED_IPS` (e.g. `badtrip.software`) |
| `XRAY_DNS_SERVERS` | `1.1.1.1:53,8.8.8.8:53` | Explicit upstream DNS resolvers (`host:port`), bypassing `/etc/resolv.conf` |
| `XRAY_MAX_CONCURRENT_SCANS` | `8` | Max concurrent outbound scans |
| `XRAY_CACHE_MAX_ENTRIES` | `2000` | Max LRU cache entries |
| `XRAY_CACHE_TTL_SECS` | `300` | Cache TTL in seconds (`0` disables caching) |
| `XRAY_SCAN_TIMEOUT_SECS` | `10` | Total per-scan timeout budget |
| `XRAY_CONNECT_TIMEOUT_SECS` | `3` | TCP/TLS connect timeout |
| `XRAY_REQUEST_TIMEOUT_SECS` | `5` | Per-HTTP-request / DNS timeout |

---

## HTTP API

- `GET /healthz` → `200 OK` `{ "status": "ok", "cacheEntries": 0 }`
- `GET /api/scan?domain=example.com` → `200 OK` JSON `ScanReport` (always includes `X-Robots-Tag: noindex, nofollow` and `Cache-Control: no-store`).
  - `400 Bad Request` for missing/invalid/internal domains.
  - `504 Gateway Timeout` if `XRAY_SCAN_TIMEOUT_SECS` is exceeded.
- `GET /` → serves the embedded UI. Requests with `?d=<domain>` automatically receive `X-Robots-Tag: noindex, nofollow`.

---

## Security Model

1. **Strict FQDN Validation:** Rejects URLs, paths, ports, userinfo, IP literals, and reserved TLDs (`.local`, `.localhost`, `.internal`, `.lan`, `.arpa`, `.home`, `.corp`, `.test`, etc.).
2. **SSRF & DNS Rebinding Protection:** Every hop resolves `A`/`AAAA` and validates **all** returned IPs against private, loopback, link-local/metadata (`169.254.0.0/16`), CGNAT (`100.64.0.0/10`), documentation, multicast, reserved, and IPv4-mapped IPv6 (`::ffff:0:0/96`) ranges. The verified IP is pinned directly on the HTTP/TLS socket.
3. **Header-Only Reads:** Uses `HEAD` (with `GET` fallback on `405`/`403`/`501` that drops the response before reading the body). Only ports `80` and `443` and schemes `http`/`https` are allowed, up to 5 redirect hops.

---

## Deployment (Linux + systemd + nginx)

1. Build the single release binary (embeds `static/` automatically):

```sh
cargo build --release
sudo install -m 0755 target/release/mail-edge-xray /usr/local/bin/mail-edge-xray
```

2. Create a dedicated system user and environment file:

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin xray
sudo mkdir -p /etc/mail-edge-xray
sudo cp .env.example /etc/mail-edge-xray/xray.env
# Edit /etc/mail-edge-xray/xray.env (set XRAY_BLOCKED_IPS=<YOUR_VPS_IP>)
```

3. Install [`deploy/mail-edge-xray.service`](deploy/mail-edge-xray.service) and [`deploy/nginx-xray.conf.example`](deploy/nginx-xray.conf.example):

```sh
sudo cp deploy/mail-edge-xray.service /etc/systemd/system/mail-edge-xray.service
sudo systemctl daemon-reload
sudo systemctl enable --now mail-edge-xray
```

---

## Standards & References

| Standard | Scope |
| :--- | :--- |
| [RFC 7208](https://datatracker.ietf.org/doc/html/rfc7208) | Sender Policy Framework (SPF) |
| [RFC 7489](https://datatracker.ietf.org/doc/html/rfc7489) | DMARC |
| [RFC 6376](https://datatracker.ietf.org/doc/html/rfc6376) | DomainKeys Identified Mail (DKIM) |
| [RFC 7505](https://datatracker.ietf.org/doc/html/rfc7505) | Null MX for non-sending domains |
| [RFC 8659](https://datatracker.ietf.org/doc/html/rfc8659) | DNS Certification Authority Authorization (CAA) |
| [RFC 8461](https://datatracker.ietf.org/doc/html/rfc8461) / [RFC 8460](https://datatracker.ietf.org/doc/html/rfc8460) | MTA-STS & SMTP TLS Reporting |
| [RFC 6797](https://datatracker.ietf.org/doc/html/rfc6797) | HTTP Strict Transport Security (HSTS) |
| [RFC 8446](https://datatracker.ietf.org/doc/html/rfc8446) / [RFC 6125](https://datatracker.ietf.org/doc/html/rfc6125) | TLS 1.3 & Server Identity Verification |
| [RFC 9110](https://datatracker.ietf.org/doc/html/rfc9110) / [RFC 9111](https://datatracker.ietf.org/doc/html/rfc9111) / [RFC 6265](https://datatracker.ietf.org/doc/html/rfc6265) | HTTP Semantics, Caching & Cookies |

---

## License

[MIT](LICENSE) — Built by **Tomasz Urban** · [BadTrip Software](https://badtrip.software).

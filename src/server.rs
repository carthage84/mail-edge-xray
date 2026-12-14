//! Axum HTTP API server and embedded static asset handler.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::extract::{ConnectInfo, Query, RawQuery, State};
use axum::http::{Extensions, HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize};

use crate::config::AppConfig;
use crate::dns::{DnsLookup, HickoryDns};
use crate::http_probe::PROBE_HEADER_NAME;
use crate::scanner::{ScanError, Scanner};

#[derive(RustEmbed)]
#[folder = "static/"]
struct StaticAssets;

struct RateLimiter {
    max_per_min: u32,
    buckets: Mutex<HashMap<IpAddr, (Instant, u32)>>,
}

impl RateLimiter {
    fn new(max_per_min: u32) -> Self {
        Self {
            max_per_min,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    fn check(&self, ip: IpAddr) -> bool {
        if self.max_per_min == 0 {
            return true;
        }
        let now = Instant::now();
        let window = Duration::from_secs(60);
        let mut map = self.buckets.lock().expect("rate limiter mutex poisoned");
        if map.len() > 4096 {
            map.retain(|_, (started, _)| now.duration_since(*started) < window);
        }
        let entry = map.entry(ip).or_insert((now, 0));
        if now.duration_since(entry.0) >= window {
            *entry = (now, 1);
            true
        } else if entry.1 < self.max_per_min {
            entry.1 += 1;
            true
        } else {
            false
        }
    }
}

struct AppState<D: DnsLookup> {
    scanner: Arc<Scanner<D>>,
    rate_limiter: Arc<RateLimiter>,
}

impl<D: DnsLookup> Clone for AppState<D> {
    fn clone(&self) -> Self {
        Self {
            scanner: self.scanner.clone(),
            rate_limiter: self.rate_limiter.clone(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct ScanQuery {
    domain: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct HealthResponse {
    status: &'static str,
    version: &'static str,
    cache_entries: usize,
}

#[derive(Debug, Serialize)]
struct ApiError {
    error: &'static str,
    message: String,
}

/// Builds the Axum `Router` for `/healthz`, `/api/scan`, `/`, and embedded static assets.
pub fn build_router<D: DnsLookup + 'static>(scanner: Arc<Scanner<D>>) -> Router {
    let rate_limiter = Arc::new(RateLimiter::new(scanner.config().rate_limit_per_min));
    let state = AppState {
        scanner,
        rate_limiter,
    };
    Router::new()
        .route("/healthz", get(healthz::<D>))
        .route("/api/scan", get(api_scan::<D>))
        .route("/", get(serve_index))
        .fallback(serve_static)
        .with_state(state)
}

/// Starts the HTTP server on `config.bind_addr` with graceful Ctrl+C shutdown.
pub async fn serve(config: AppConfig) -> Result<(), String> {
    let dns = HickoryDns::new(
        &config.dns_servers,
        Duration::from_secs(config.request_timeout_secs),
    )?;
    let bind_addr = config.bind_addr;
    let scanner = Arc::new(Scanner::new(Arc::new(dns), config));
    let app = build_router(scanner);

    let listener = tokio::net::TcpListener::bind(bind_addr)
        .await
        .map_err(|e| format!("failed to bind {bind_addr}: {e}"))?;

    println!("mail-edge-xray listening on http://{bind_addr}");

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .map_err(|e| format!("server error: {e}"))
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

async fn healthz<D: DnsLookup>(State(state): State<AppState<D>>) -> Response {
    let body = HealthResponse {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
        cache_entries: state.scanner.cache().len(),
    };
    let mut resp = (StatusCode::OK, Json(body)).into_response();
    apply_api_security_headers(resp.headers_mut(), false);
    resp
}

async fn api_scan<D: DnsLookup>(
    method: Method,
    headers: HeaderMap,
    extensions: Extensions,
    State(state): State<AppState<D>>,
    Query(query): Query<ScanQuery>,
) -> Response {
    // Axum routes HEAD to `get()` by default; refuse HEAD on `/api/scan` to block self-probe loops.
    if method != Method::GET {
        return api_error(
            StatusCode::METHOD_NOT_ALLOWED,
            "method_not_allowed",
            "Only GET requests are allowed on /api/scan.".to_owned(),
        );
    }

    // Refuse outbound probe self-calls regardless of CDN, IP, or hostname.
    let is_probe_ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ua| ua.to_ascii_lowercase().starts_with("mail-edge-xray/"));
    if headers.contains_key(PROBE_HEADER_NAME) || is_probe_ua {
        return api_error(
            StatusCode::FORBIDDEN,
            "probe_loop_blocked",
            "Recursive scanner requests are not permitted.".to_owned(),
        );
    }

    // Block cross-site browser triggers (e.g. `<img src>` or `fetch(..., { mode: "no-cors" })`).
    if headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("cross-site"))
    {
        return api_error(
            StatusCode::FORBIDDEN,
            "cross_site_blocked",
            "Cross-site browser requests to /api/scan are not permitted.".to_owned(),
        );
    }

    let peer_ip = extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());
    let client_ip = extract_client_ip(&headers, peer_ip);
    if !state.rate_limiter.check(client_ip) {
        return api_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Rate limit exceeded — please wait before scanning again.".to_owned(),
        );
    }

    let Some(raw_domain) = query
        .domain
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return api_error(
            StatusCode::BAD_REQUEST,
            "missing_domain",
            "Query parameter 'domain' is required.".to_owned(),
        );
    };

    match state.scanner.scan(raw_domain).await {
        Ok(report) => {
            let mut resp = (StatusCode::OK, Json(report)).into_response();
            apply_api_security_headers(resp.headers_mut(), true);
            resp
        }
        Err(ScanError::InvalidDomain(err)) => {
            api_error(StatusCode::BAD_REQUEST, "invalid_domain", err.to_string())
        }
        Err(ScanError::TimedOut(secs)) => api_error(
            StatusCode::GATEWAY_TIMEOUT,
            "scan_timeout",
            format!("Scan timed out after {secs}s."),
        ),
        Err(ScanError::Busy) => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "scanner_busy",
            "All concurrent scan slots are currently busy; retry shortly.".to_owned(),
        ),
        Err(ScanError::ConcurrencyClosed) => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "service_unavailable",
            "Scan concurrency limiter closed.".to_owned(),
        ),
    }
}

fn extract_client_ip(headers: &HeaderMap, peer_ip: Option<IpAddr>) -> IpAddr {
    // Only trust X-Real-IP / X-Forwarded-For when the direct peer is loopback (local reverse proxy).
    if peer_ip.is_some_and(|ip| ip.is_loopback()) {
        if let Some(ip) = headers
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
        {
            return ip;
        }
        if let Some(ip) = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(',').next_back())
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
        {
            return ip;
        }
    }
    peer_ip.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
}

fn api_error(status: StatusCode, code: &'static str, message: String) -> Response {
    let mut resp = (
        status,
        Json(ApiError {
            error: code,
            message,
        }),
    )
        .into_response();
    apply_api_security_headers(resp.headers_mut(), true);
    resp
}

fn apply_api_security_headers(headers: &mut HeaderMap, noindex: bool) {
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if noindex {
        headers.insert(
            header::HeaderName::from_static("x-robots-tag"),
            HeaderValue::from_static("noindex, nofollow"),
        );
    }
}

const INDEX_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'";

async fn serve_index(RawQuery(raw_query): RawQuery) -> Response {
    let has_domain_param = raw_query
        .as_deref()
        .is_some_and(|q| q.split('&').any(|kv| kv.starts_with("d=")));

    let Some(asset) = StaticAssets::get("index.html") else {
        return (StatusCode::NOT_FOUND, "index.html missing").into_response();
    };

    let html =
        String::from_utf8_lossy(&asset.data).replace("{{VERSION}}", env!("CARGO_PKG_VERSION"));

    let mut resp = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-cache")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::CONTENT_SECURITY_POLICY, INDEX_CSP)
        .body(Body::from(html))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response());

    if has_domain_param {
        resp.headers_mut().insert(
            header::HeaderName::from_static("x-robots-tag"),
            HeaderValue::from_static("noindex, nofollow"),
        );
    }

    resp
}

async fn serve_static(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    if path.is_empty() || path.split('/').any(|seg| seg == "..") {
        return StatusCode::NOT_FOUND.into_response();
    }

    let Some(asset) = StaticAssets::get(path) else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let mime = mime_guess::from_path(path).first_or_octet_stream();
    let cache_control = if path.ends_with(".html") {
        "no-cache"
    } else if path.ends_with(".woff2") {
        "public, max-age=86400"
    } else {
        "public, max-age=300"
    };

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, mime.as_ref())
        .header(header::CACHE_CONTROL, cache_control)
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(Body::from(asset.data.into_owned()))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::DnsError;
    use crate::dns::mock::MockDns;
    use crate::model::MxRecord;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn test_app() -> Router {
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
                .with_ips_err("example.com", DnsError::NoData),
        );
        let scanner = Arc::new(Scanner::new(dns, AppConfig::default()));
        build_router(scanner)
    }

    #[tokio::test]
    async fn healthz_returns_ok_json() {
        let app = test_app();
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get("cache-control").unwrap(), "no-store");
        assert_eq!(
            resp.headers().get("x-content-type-options").unwrap(),
            "nosniff"
        );

        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["status"], "ok");
        assert_eq!(json["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(json["cacheEntries"], 0);
    }

    #[tokio::test]
    async fn api_scan_returns_report_with_noindex_header_and_caches() {
        let app = test_app();
        let resp1 = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/scan?domain=example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(resp1.status(), StatusCode::OK);
        assert_eq!(
            resp1.headers().get("x-robots-tag").unwrap(),
            "noindex, nofollow"
        );
        let bytes1 = resp1.into_body().collect().await.unwrap().to_bytes();
        let json1: serde_json::Value = serde_json::from_slice(&bytes1).unwrap();
        assert_eq!(json1["domain"], "example.com");
        assert_eq!(json1["cached"], false);

        let resp2 = app
            .oneshot(
                Request::builder()
                    .uri("/api/scan?domain=example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp2.status(), StatusCode::OK);
        let bytes2 = resp2.into_body().collect().await.unwrap().to_bytes();
        let json2: serde_json::Value = serde_json::from_slice(&bytes2).unwrap();
        assert_eq!(json2["cached"], true);
    }

    #[tokio::test]
    async fn api_scan_rejects_missing_or_invalid_domain_with_400_and_noindex() {
        let app = test_app();

        let missing = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/scan")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            missing.headers().get("x-robots-tag").unwrap(),
            "noindex, nofollow"
        );

        let invalid = app
            .oneshot(
                Request::builder()
                    .uri("/api/scan?domain=http://127.0.0.1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(invalid.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            invalid.headers().get("x-robots-tag").unwrap(),
            "noindex, nofollow"
        );
    }

    #[tokio::test]
    async fn index_adds_noindex_only_when_d_query_param_present() {
        let app = test_app();

        let home = app
            .clone()
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(home.status(), StatusCode::OK);
        assert!(home.headers().get("x-robots-tag").is_none());
        let home_body = String::from_utf8(
            home.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(home_body.contains(&format!("v{}", env!("CARGO_PKG_VERSION"))));
        assert!(!home_body.contains("{{VERSION}}"));

        let shared = app
            .oneshot(
                Request::builder()
                    .uri("/?d=example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(shared.status(), StatusCode::OK);
        assert_eq!(
            shared.headers().get("x-robots-tag").unwrap(),
            "noindex, nofollow"
        );
    }

    #[tokio::test]
    async fn static_fallback_returns_404_for_missing_assets() {
        let app = test_app();
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/does-not-exist.js")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn static_serves_css_and_js_with_mime_and_nosniff() {
        let app = test_app();

        let css = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/css/style.css")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(css.status(), StatusCode::OK);
        assert!(
            css.headers()
                .get("content-type")
                .unwrap()
                .to_str()
                .unwrap()
                .contains("text/css")
        );
        assert_eq!(
            css.headers().get("x-content-type-options").unwrap(),
            "nosniff"
        );

        let js = app
            .oneshot(
                Request::builder()
                    .uri("/js/app.js")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(js.status(), StatusCode::OK);
        assert!(
            js.headers()
                .get("content-type")
                .unwrap()
                .to_str()
                .unwrap()
                .contains("javascript")
        );
        assert_eq!(
            js.headers().get("x-content-type-options").unwrap(),
            "nosniff"
        );
    }

    #[tokio::test]
    async fn serves_social_seo_metadata_and_static_assets() {
        let app = test_app();

        let home = app
            .clone()
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(home.status(), StatusCode::OK);
        assert!(home.headers().get("x-robots-tag").is_none());
        assert!(
            home.headers()
                .get(header::CONTENT_SECURITY_POLICY)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|csp| csp.contains("default-src 'self'"))
        );
        let html = String::from_utf8(
            home.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(!html.contains("fonts.googleapis.com"));
        for needle in [
            "og:image",
            "twitter:card",
            "rel=\"canonical\"",
            "favicon.svg",
            "<a class=\"brand\" href=\"https://xray.badtrip.software/\">",
        ] {
            assert!(html.contains(needle), "index.html missing '{needle}'");
        }

        let og = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/og-image.png")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(og.status(), StatusCode::OK);
        assert!(
            og.headers()
                .get("content-type")
                .unwrap()
                .to_str()
                .unwrap()
                .contains("image/png")
        );
        let og_bytes = og.into_body().collect().await.unwrap().to_bytes();
        assert!(og_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));

        let fav = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/favicon.svg")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(fav.status(), StatusCode::OK);
        assert!(
            fav.headers()
                .get("content-type")
                .unwrap()
                .to_str()
                .unwrap()
                .contains("image/svg+xml")
        );

        let robots = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/robots.txt")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(robots.status(), StatusCode::OK);
        let robots_body = String::from_utf8(
            robots
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(robots_body.contains("Disallow: /api/"));

        let font = app
            .oneshot(
                Request::builder()
                    .uri("/fonts/fira-code-latin-wght-normal.woff2")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(font.status(), StatusCode::OK);
        assert!(
            font.headers()
                .get("content-type")
                .unwrap()
                .to_str()
                .unwrap()
                .contains("font/woff2")
        );
        let font_bytes = font.into_body().collect().await.unwrap().to_bytes();
        assert!(font_bytes.starts_with(b"wOF2"));
    }

    #[tokio::test]
    async fn api_scan_blocks_head_probe_loops_cross_site_and_rate_limits() {
        let app = test_app();

        // 1. HEAD /api/scan is rejected with 405 Method Not Allowed.
        let head = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::HEAD)
                    .uri("/api/scan?domain=example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(head.status(), StatusCode::METHOD_NOT_ALLOWED);

        // 2. Self-probe header and scanner User-Agent are rejected with 403 Forbidden.
        let probe_hdr = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/scan?domain=example.com")
                    .header(PROBE_HEADER_NAME, "1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(probe_hdr.status(), StatusCode::FORBIDDEN);

        let probe_ua = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/scan?domain=example.com")
                    .header(header::USER_AGENT, "mail-edge-xray/0.1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(probe_ua.status(), StatusCode::FORBIDDEN);

        // 3. Cross-site browser requests are rejected with 403 Forbidden.
        let cross_site = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/scan?domain=example.com")
                    .header("sec-fetch-site", "cross-site")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(cross_site.status(), StatusCode::FORBIDDEN);

        // 4. In-process rate limiter returns 429 once limit is exceeded.
        let dns = Arc::new(MockDns::new().with_ips_err("example.com", DnsError::NoData));
        let cfg = AppConfig {
            rate_limit_per_min: 2,
            ..AppConfig::default()
        };
        let limited_app = build_router(Arc::new(Scanner::new(dns, cfg)));
        for _ in 0..2 {
            let ok = limited_app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri("/api/scan?domain=example.com")
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(ok.status(), StatusCode::OK);
        }
        let blocked = limited_app
            .oneshot(
                Request::builder()
                    .uri("/api/scan?domain=example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);

        // 5. X-Forwarded-For uses rightmost proxy-appended IP only when peer is loopback.
        let mut xff_headers = HeaderMap::new();
        xff_headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.9, 198.51.100.7"),
        );
        assert_eq!(
            extract_client_ip(&xff_headers, Some(IpAddr::V4(Ipv4Addr::LOCALHOST))),
            "198.51.100.7".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            extract_client_ip(&xff_headers, Some("198.51.100.42".parse().unwrap())),
            "198.51.100.42".parse::<IpAddr>().unwrap()
        );
    }
}

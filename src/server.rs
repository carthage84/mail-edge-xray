//! Axum HTTP API server and embedded static asset handler.

use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::extract::{Query, RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize};

use crate::config::AppConfig;
use crate::dns::{DnsLookup, HickoryDns};
use crate::scanner::{ScanError, Scanner};

#[derive(RustEmbed)]
#[folder = "static/"]
struct StaticAssets;

struct AppState<D: DnsLookup> {
    scanner: Arc<Scanner<D>>,
}

impl<D: DnsLookup> Clone for AppState<D> {
    fn clone(&self) -> Self {
        Self {
            scanner: self.scanner.clone(),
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
    let state = AppState { scanner };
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

    axum::serve(listener, app)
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
    State(state): State<AppState<D>>,
    Query(query): Query<ScanQuery>,
) -> Response {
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
        Err(ScanError::ConcurrencyClosed) => api_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "service_unavailable",
            "Scan concurrency limiter closed.".to_owned(),
        ),
    }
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
        let html = String::from_utf8(
            home.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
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
    }
}

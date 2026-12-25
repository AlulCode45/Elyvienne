use axum::Router;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;

const INDEX_HTML: &str = include_str!("../dashboard/index.html");
const STYLE_CSS: &str = include_str!("../dashboard/style.css");
const APP_JS: &str = include_str!("../dashboard/app.js");

const CSP: &str = "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; frame-ancestors 'none'";

pub fn dashboard_routes<S: Clone + Send + Sync + 'static>() -> Router<S> {
    Router::new()
        .route("/", get(redirect_to_dashboard))
        .route("/dashboard", get(serve_index))
        .route("/dashboard/style.css", get(serve_css))
        .route("/dashboard/app.js", get(serve_js))
}

async fn redirect_to_dashboard() -> Redirect {
    Redirect::temporary("/dashboard")
}

async fn serve_index() -> Response {
    static_asset_response(INDEX_HTML, "text/html; charset=utf-8")
}

async fn serve_css() -> Response {
    static_asset_response(STYLE_CSS, "text/css; charset=utf-8")
}

async fn serve_js() -> Response {
    static_asset_response(APP_JS, "application/javascript; charset=utf-8")
}

fn static_asset_response(body: &'static str, content_type: &'static str) -> Response {
    let mut resp = (StatusCode::OK, body).into_response();
    let headers = resp.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

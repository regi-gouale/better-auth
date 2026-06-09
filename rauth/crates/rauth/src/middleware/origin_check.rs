use axum::{
    extract::{Request, State},
    middleware::Next,
    response::{IntoResponse, Response},
    http::StatusCode,
};
use std::sync::Arc;
use crate::context::AppContext;
use crate::trusted_origins::is_trusted_origin;

pub async fn origin_check_layer(
    State(ctx): State<Arc<AppContext>>,
    request: Request,
    next: Next,
) -> Response {
    // Skip CSRF for safe methods
    let method = request.method();
    if method == "GET" || method == "HEAD" || method == "OPTIONS" {
        return next.run(request).await;
    }

    // Skip if explicitly disabled
    if ctx.auth.options.skip_csrf_check {
        return next.run(request).await;
    }

    // Check Origin header
    let origin = request.headers()
        .get("origin")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    if let Some(origin) = &origin {
        if !is_trusted_origin(origin, &ctx.auth.trusted_origins) {
            return (
                StatusCode::UNAUTHORIZED,
                serde_json::json!({ "error": "Origin not trusted" }).to_string(),
            ).into_response();
        }
    }

    next.run(request).await
}

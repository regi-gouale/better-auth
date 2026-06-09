use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use std::sync::Arc;
use serde_json::json;
use crate::context::AppContext;
use rauth_cookies::utils::{parse_cookies, unsign_cookie_value};
use rauth_core::error::AuthError;

pub async fn sign_out(
    State(ctx): State<Arc<AppContext>>,
    headers: HeaderMap,
) -> Response {
    match handle_sign_out(ctx, headers).await {
        Ok(_) => (StatusCode::OK, Json(json!({ "success": true }))).into_response(),
        Err(e) => {
            let status = StatusCode::from_u16(e.status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            (status, Json(json!({ "error": e.to_string() }))).into_response()
        }
    }
}

async fn handle_sign_out(ctx: Arc<AppContext>, headers: HeaderMap) -> Result<(), AuthError> {
    let cookie_header = headers.get("cookie")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let cookies = parse_cookies(cookie_header);
    let cookie_name = format!("{}.session_token", "better-auth");

    if let Some(signed_token) = cookies.get(&cookie_name) {
        if let Ok(Some(token)) = unsign_cookie_value(signed_token, ctx.secret()) {
            ctx.db.delete_session_by_token(&token).await?;
        }
    }

    Ok(())
}

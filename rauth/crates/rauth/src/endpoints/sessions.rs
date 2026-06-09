use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use std::sync::Arc;
use serde::Deserialize;
use serde_json::json;
use crate::context::AppContext;
use rauth_cookies::utils::{parse_cookies, unsign_cookie_value};
use rauth_core::error::AuthError;

fn get_session_token(headers: &HeaderMap, ctx: &AppContext) -> Option<String> {
    let cookie_header = headers.get("cookie").and_then(|v| v.to_str().ok())?;
    let cookies = parse_cookies(cookie_header);
    let cookie_name = format!("{}.session_token", "better-auth");
    let signed = cookies.get(&cookie_name)?;
    unsign_cookie_value(signed, ctx.secret()).ok()?
}

pub async fn list_sessions(
    State(ctx): State<Arc<AppContext>>,
    headers: HeaderMap,
) -> Response {
    let token = match get_session_token(&headers, &ctx) {
        Some(t) => t,
        None => return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "Unauthorized" }))).into_response(),
    };

    let sw = match ctx.db.find_session(&token).await {
        Ok(Some(sw)) => sw,
        _ => return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "Unauthorized" }))).into_response(),
    };

    match ctx.db.adapter().find_sessions_by_user_id(&sw.user.id).await {
        Ok(sessions) => (StatusCode::OK, Json(json!(sessions))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

#[derive(Deserialize)]
pub struct RevokeSessionBody {
    pub token: String,
}

pub async fn revoke_session(
    State(ctx): State<Arc<AppContext>>,
    headers: HeaderMap,
    Json(body): Json<RevokeSessionBody>,
) -> Response {
    let current_token = match get_session_token(&headers, &ctx) {
        Some(t) => t,
        None => return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "Unauthorized" }))).into_response(),
    };

    // Verify caller is authenticated
    match ctx.db.find_session(&current_token).await {
        Ok(Some(_)) => {}
        _ => return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "Unauthorized" }))).into_response(),
    }

    match ctx.db.delete_session_by_token(&body.token).await {
        Ok(_) => (StatusCode::OK, Json(json!({ "success": true }))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

pub async fn revoke_other_sessions(
    State(ctx): State<Arc<AppContext>>,
    headers: HeaderMap,
) -> Response {
    let token = match get_session_token(&headers, &ctx) {
        Some(t) => t,
        None => return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "Unauthorized" }))).into_response(),
    };

    let sw = match ctx.db.find_session(&token).await {
        Ok(Some(sw)) => sw,
        _ => return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "Unauthorized" }))).into_response(),
    };

    match ctx.db.adapter().delete_sessions_by_user_id_except(&sw.user.id, &sw.session.id).await {
        Ok(_) => (StatusCode::OK, Json(json!({ "success": true }))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

pub async fn revoke_sessions(
    State(ctx): State<Arc<AppContext>>,
    headers: HeaderMap,
) -> Response {
    let token = match get_session_token(&headers, &ctx) {
        Some(t) => t,
        None => return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "Unauthorized" }))).into_response(),
    };

    let sw = match ctx.db.find_session(&token).await {
        Ok(Some(sw)) => sw,
        _ => return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "Unauthorized" }))).into_response(),
    };

    match ctx.db.adapter().delete_sessions_by_user_id(&sw.user.id).await {
        Ok(_) => (StatusCode::OK, Json(json!({ "success": true }))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

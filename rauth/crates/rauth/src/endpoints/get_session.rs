use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use std::sync::Arc;
use serde_json::{json, Value};
use crate::context::AppContext;
use rauth_cookies::utils::{parse_cookies, unsign_cookie_value};

pub async fn get_session(
    State(ctx): State<Arc<AppContext>>,
    headers: HeaderMap,
) -> Response {
    let cookie_header = headers.get("cookie")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let cookies = parse_cookies(cookie_header);
    let cookie_name = format!("{}.session_token", "better-auth");

    let token = cookies.get(&cookie_name)
        .and_then(|signed| unsign_cookie_value(signed, ctx.secret()).ok())
        .flatten();

    let Some(token) = token else {
        return (StatusCode::OK, Json(Value::Null)).into_response();
    };

    match ctx.db.find_session(&token).await {
        Ok(Some(sw)) => {
            // Refresh session in background if needed
            let db = ctx.db.clone();
            let session = sw.session.clone();
            tokio::spawn(async move {
                let _ = db.refresh_session_if_needed(&session).await;
            });

            (StatusCode::OK, Json(json!({
                "session": sw.session,
                "user": sw.user,
            }))).into_response()
        }
        Ok(None) => (StatusCode::OK, Json(Value::Null)).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        ).into_response(),
    }
}

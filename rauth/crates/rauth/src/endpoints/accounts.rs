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

pub async fn list_accounts(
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

    match ctx.db.find_accounts_by_user_id(&sw.user.id).await {
        Ok(accounts) => {
            let public: Vec<_> = accounts.into_iter().map(|a| json!({
                "id": a.id,
                "providerId": a.provider_id,
                "accountId": a.account_id,
                "userId": a.user_id,
                "createdAt": a.created_at,
                "updatedAt": a.updated_at,
                "scopes": a.scopes(),
            })).collect();
            (StatusCode::OK, Json(json!(public))).into_response()
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnlinkAccountBody {
    pub provider_id: String,
}

pub async fn unlink_account(
    State(ctx): State<Arc<AppContext>>,
    headers: HeaderMap,
    Json(body): Json<UnlinkAccountBody>,
) -> Response {
    match handle_unlink_account(ctx, headers, body).await {
        Ok(_) => (StatusCode::OK, Json(json!({ "success": true }))).into_response(),
        Err(e) => {
            let status = StatusCode::from_u16(e.status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            (status, Json(json!({ "error": e.to_string() }))).into_response()
        }
    }
}

async fn handle_unlink_account(
    ctx: Arc<AppContext>,
    headers: HeaderMap,
    body: UnlinkAccountBody,
) -> Result<(), AuthError> {
    let token = get_session_token(&headers, &ctx).ok_or(AuthError::Unauthorized)?;
    let sw = ctx.db.find_session(&token).await?.ok_or(AuthError::Unauthorized)?;

    let accounts = ctx.db.find_accounts_by_user_id(&sw.user.id).await?;

    if accounts.len() <= 1 {
        return Err(AuthError::CannotDeleteLastAccount);
    }

    let account = accounts.into_iter()
        .find(|a| a.provider_id == body.provider_id)
        .ok_or(AuthError::NotFound)?;

    ctx.db.adapter().delete_account(&account.provider_id, &account.account_id).await
        .map_err(|e| AuthError::DatabaseError(e.to_string()))?;

    Ok(())
}

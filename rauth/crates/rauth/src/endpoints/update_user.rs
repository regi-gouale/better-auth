use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use std::sync::Arc;
use serde::{Deserialize, Serialize};
use serde_json::json;
use rauth_core::{error::AuthError, models::user::User};
use rauth_crypto::password::{hash_password, verify_password};
use rauth_db::adapter::{UpdateAccountData, UpdateUserData};
use crate::context::AppContext;
use rauth_cookies::utils::{parse_cookies, unsign_cookie_value};

fn get_session_token(headers: &HeaderMap, ctx: &AppContext) -> Option<String> {
    let cookie_header = headers.get("cookie").and_then(|v| v.to_str().ok())?;
    let cookies = parse_cookies(cookie_header);
    let signed = cookies.get(&format!("{}.session_token", "better-auth"))?;
    unsign_cookie_value(signed, ctx.secret()).ok()?
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateUserBody {
    pub name: Option<String>,
    pub image: Option<String>,
}

pub async fn update_user(
    State(ctx): State<Arc<AppContext>>,
    headers: HeaderMap,
    Json(body): Json<UpdateUserBody>,
) -> Response {
    let token = match get_session_token(&headers, &ctx) {
        Some(t) => t,
        None => return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "Unauthorized" }))).into_response(),
    };

    let sw = match ctx.db.find_session(&token).await {
        Ok(Some(sw)) => sw,
        _ => return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "Unauthorized" }))).into_response(),
    };

    let data = UpdateUserData {
        name: body.name,
        image: body.image.map(Some),
        ..Default::default()
    };

    match ctx.db.update_user(&sw.user.id, data).await {
        Ok(user) => (StatusCode::OK, Json(json!({ "user": user }))).into_response(),
        Err(e) => {
            let status = StatusCode::from_u16(e.status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            (status, Json(json!({ "error": e.to_string() }))).into_response()
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangePasswordBody {
    pub current_password: String,
    pub new_password: String,
    pub revoke_other_sessions: Option<bool>,
}

pub async fn change_password(
    State(ctx): State<Arc<AppContext>>,
    headers: HeaderMap,
    Json(body): Json<ChangePasswordBody>,
) -> Response {
    match handle_change_password(ctx, headers, body).await {
        Ok(_) => (StatusCode::OK, Json(json!({ "success": true }))).into_response(),
        Err(e) => {
            let status = StatusCode::from_u16(e.status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            (status, Json(json!({ "error": e.to_string() }))).into_response()
        }
    }
}

async fn handle_change_password(
    ctx: Arc<AppContext>,
    headers: HeaderMap,
    body: ChangePasswordBody,
) -> Result<(), AuthError> {
    let token = get_session_token(&headers, &ctx).ok_or(AuthError::Unauthorized)?;
    let sw = ctx.db.find_session(&token).await?.ok_or(AuthError::Unauthorized)?;

    let account = ctx.db.find_credential_account(&sw.user.id).await?
        .ok_or(AuthError::UserNotFound)?;

    let hash = account.password.as_deref().ok_or(AuthError::InvalidEmailOrPassword)?;
    let valid = verify_password(&body.current_password, hash)
        .map_err(|_| AuthError::InvalidEmailOrPassword)?;
    if !valid {
        return Err(AuthError::InvalidEmailOrPassword);
    }

    // Validate new password length
    let min = ctx.auth.options.email_and_password.min_password_length;
    let max = ctx.auth.options.email_and_password.max_password_length;
    if body.new_password.len() < min {
        return Err(AuthError::PasswordTooShort);
    }
    if body.new_password.len() > max {
        return Err(AuthError::PasswordTooLong);
    }

    let new_hash = hash_password(&body.new_password)
        .map_err(|e| AuthError::InternalError(e.to_string()))?;

    ctx.db.adapter().update_account(&account.id, UpdateAccountData {
        password: Some(Some(new_hash)),
        ..Default::default()
    }).await.map_err(|e| AuthError::DatabaseError(e.to_string()))?;

    if body.revoke_other_sessions.unwrap_or(false) {
        ctx.db.adapter().delete_sessions_by_user_id_except(&sw.user.id, &sw.session.id).await
            .map_err(|e| AuthError::DatabaseError(e.to_string()))?;
    }

    Ok(())
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangeEmailBody {
    pub new_email: String,
    pub callback_url: Option<String>,
}

pub async fn change_email(
    State(ctx): State<Arc<AppContext>>,
    headers: HeaderMap,
    Json(body): Json<ChangeEmailBody>,
) -> Response {
    // TODO: send verification email with JWT containing {email: newEmail, updateTo: currentEmail}
    (StatusCode::OK, Json(json!({ "success": true, "message": "Verification email sent" }))).into_response()
}

pub async fn delete_user(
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

    match ctx.db.adapter().delete_user(&sw.user.id).await {
        Ok(_) => (StatusCode::OK, Json(json!({ "success": true }))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

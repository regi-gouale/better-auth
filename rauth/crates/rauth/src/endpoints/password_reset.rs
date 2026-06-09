use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Redirect, Response},
    Json,
};
use std::sync::Arc;
use serde::{Deserialize, Serialize};
use serde_json::json;
use chrono::{Duration, Utc};
use rauth_core::{error::AuthError, models::verification::Verification};
use rauth_crypto::{password::hash_password, utils::generate_token};
use rauth_db::adapter::{UpdateAccountData};
use crate::context::AppContext;
use rauth_cookies::utils::{parse_cookies, unsign_cookie_value};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestPasswordResetBody {
    pub email: String,
    pub redirect_to: Option<String>,
}

pub async fn request_password_reset(
    State(ctx): State<Arc<AppContext>>,
    Json(body): Json<RequestPasswordResetBody>,
) -> Response {
    // Always return success to avoid email enumeration
    let _ = handle_request_password_reset(ctx, body).await;
    (StatusCode::OK, Json(json!({ "status": true, "message": "If an account with that email exists, a reset link has been sent." }))).into_response()
}

async fn handle_request_password_reset(
    ctx: Arc<AppContext>,
    body: RequestPasswordResetBody,
) -> Result<(), AuthError> {
    let send_fn = ctx.auth.options.email_and_password.send_reset_password.as_ref()
        .ok_or(AuthError::InternalError("No email sender configured".to_string()))?;

    let user = ctx.db.find_user_by_email(&body.email).await?
        .ok_or(AuthError::UserNotFound)?;

    let token = generate_token(24);
    let identifier = format!("reset-password:{}", token);
    let now = Utc::now();
    let verification = Verification {
        id: rauth_crypto::utils::generate_id(),
        identifier,
        value: user.email.clone(),
        expires_at: now + Duration::hours(1),
        created_at: now,
        updated_at: now,
    };
    ctx.db.create_verification(verification).await?;

    let url = format!("{}/reset-password/{}?callbackURL={}",
        ctx.auth.base_url,
        token,
        body.redirect_to.as_deref().unwrap_or("/"),
    );

    send_fn.send(&user, &url, &token).await
        .map_err(|e| AuthError::InternalError(e.to_string()))?;

    Ok(())
}

#[derive(Deserialize)]
pub struct ResetPasswordQuery {
    #[serde(rename = "callbackURL")]
    pub callback_url: Option<String>,
}

pub async fn verify_reset_token(
    State(ctx): State<Arc<AppContext>>,
    Path(token): Path<String>,
    Query(query): Query<ResetPasswordQuery>,
) -> Response {
    let identifier = format!("reset-password:{}", token);
    let verification = ctx.db.find_verification_by_identifier(&identifier).await;

    let callback = query.callback_url.as_deref().unwrap_or("/");

    match verification {
        Ok(Some(_)) => {
            let redirect_url = format!("{}?token={}", callback, token);
            Redirect::temporary(&redirect_url).into_response()
        }
        _ => {
            let redirect_url = format!("{}?error=INVALID_TOKEN", callback);
            Redirect::temporary(&redirect_url).into_response()
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResetPasswordBody {
    pub new_password: String,
    pub token: String,
}

pub async fn reset_password(
    State(ctx): State<Arc<AppContext>>,
    Json(body): Json<ResetPasswordBody>,
) -> Response {
    match handle_reset_password(ctx, body).await {
        Ok(_) => (StatusCode::OK, Json(json!({ "success": true }))).into_response(),
        Err(e) => {
            let status = StatusCode::from_u16(e.status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            (status, Json(json!({ "error": e.to_string() }))).into_response()
        }
    }
}

async fn handle_reset_password(ctx: Arc<AppContext>, body: ResetPasswordBody) -> Result<(), AuthError> {
    let identifier = format!("reset-password:{}", body.token);

    let verification = ctx.db.find_verification_by_identifier(&identifier).await?
        .ok_or(AuthError::InvalidToken)?;

    // Hash new password
    let hash = hash_password(&body.new_password)
        .map_err(|e| AuthError::InternalError(e.to_string()))?;

    // Find user and their credential account
    let user = ctx.db.find_user_by_email(&verification.value).await?
        .ok_or(AuthError::UserNotFound)?;

    let account = ctx.db.find_credential_account(&user.id).await?
        .ok_or(AuthError::UserNotFound)?;

    // Update password
    ctx.db.adapter().update_account(&account.id, UpdateAccountData {
        password: Some(Some(hash)),
        ..Default::default()
    }).await.map_err(|e| AuthError::DatabaseError(e.to_string()))?;

    // Delete verification token
    ctx.db.delete_verification_by_identifier(&identifier).await?;

    Ok(())
}

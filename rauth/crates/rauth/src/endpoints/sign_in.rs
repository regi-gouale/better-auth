use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use std::sync::Arc;
use serde::{Deserialize, Serialize};
use rauth_core::{error::AuthError, models::user::User};
use rauth_crypto::password::verify_password;
use crate::context::AppContext;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignInEmailBody {
    pub email: String,
    pub password: String,
    pub remember_me: Option<bool>,
    pub callback_url: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignInEmailResponse {
    pub token: String,
    pub user: User,
}

pub async fn sign_in_email(
    State(ctx): State<Arc<AppContext>>,
    headers: HeaderMap,
    Json(body): Json<SignInEmailBody>,
) -> Response {
    match handle_sign_in_email(ctx, headers, body).await {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(e) => error_response(e),
    }
}

async fn handle_sign_in_email(
    ctx: Arc<AppContext>,
    headers: HeaderMap,
    body: SignInEmailBody,
) -> Result<SignInEmailResponse, AuthError> {
    if !ctx.auth.options.email_and_password.enabled {
        return Err(AuthError::EmailPasswordSignUpDisabled);
    }

    let email = body.email.to_lowercase();

    // Find user
    let user = ctx.db.find_user_by_email(&email).await?
        .ok_or(AuthError::InvalidEmailOrPassword)?;

    // Check email verified if required
    if ctx.auth.options.email_and_password.require_email_verification && !user.email_verified {
        return Err(AuthError::EmailNotVerified);
    }

    // Find credential account
    let account = ctx.db.find_credential_account(&user.id).await?
        .ok_or(AuthError::InvalidEmailOrPassword)?;

    let hash = account.password.as_deref().ok_or(AuthError::InvalidEmailOrPassword)?;

    // Verify password
    let valid = verify_password(&body.password, hash)
        .map_err(|_| AuthError::InvalidEmailOrPassword)?;
    if !valid {
        return Err(AuthError::InvalidEmailOrPassword);
    }

    // Create session
    let ip = headers.get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .map(String::from);
    let ua = headers.get("user-agent")
        .and_then(|v| v.to_str().ok())
        .map(String::from);
    let remember_me = body.remember_me.unwrap_or(true);
    let session = ctx.db.create_session(&user.id, ip, ua, remember_me).await?;

    Ok(SignInEmailResponse { token: session.token, user })
}

fn error_response(err: AuthError) -> Response {
    let status = StatusCode::from_u16(err.status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (status, Json(serde_json::json!({ "error": err.to_string() }))).into_response()
}

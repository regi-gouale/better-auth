use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use chrono::{Duration, Utc};
use std::sync::Arc;
use serde::{Deserialize, Serialize};
use rauth_core::{error::AuthError, models::{user::User, verification::Verification}};
use rauth_crypto::password::verify_password;
use rauth_crypto::utils::generate_id;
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
    pub two_factor_required: bool,
    pub two_factor_token: Option<String>,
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
    if ctx.db.find_two_factor_by_user_id(&user.id).await?.is_some() {
        let token = generate_id();
        let now = Utc::now();
        let verification = Verification {
            id: generate_id(),
            identifier: format!("2fa_challenge:{}", token),
            value: user.id.clone(),
            expires_at: now + Duration::minutes(10),
            created_at: now,
            updated_at: now,
        };
        ctx.db.create_verification(verification).await?;
        return Ok(SignInEmailResponse {
            token: String::new(),
            user,
            two_factor_required: true,
            two_factor_token: Some(token),
        });
    }

    let session = ctx.db.create_session(&user.id, ip, ua, remember_me).await?;

    Ok(SignInEmailResponse { token: session.token, user, two_factor_required: false, two_factor_token: None })
}

fn error_response(err: AuthError) -> Response {
    let status = StatusCode::from_u16(err.status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (status, Json(serde_json::json!({ "error": err.to_string() }))).into_response()
}

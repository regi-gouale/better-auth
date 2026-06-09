use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use std::sync::Arc;
use serde::{Deserialize, Serialize};
use rauth_core::{error::AuthError, models::user::User};
use rauth_crypto::{password::hash_password, utils::generate_id};
use rauth_db::adapter::UpdateAccountData;
use chrono::Utc;
use rauth_core::models::account::Account;
use crate::context::AppContext;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignUpEmailBody {
    pub name: String,
    pub email: String,
    pub password: String,
    pub image: Option<String>,
    pub callback_url: Option<String>,
    pub remember_me: Option<bool>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignUpEmailResponse {
    pub token: Option<String>,
    pub user: User,
}

pub async fn sign_up_email(
    State(ctx): State<Arc<AppContext>>,
    headers: HeaderMap,
    Json(body): Json<SignUpEmailBody>,
) -> Response {
    match handle_sign_up_email(ctx, headers, body).await {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(e) => error_response(e),
    }
}

async fn handle_sign_up_email(
    ctx: Arc<AppContext>,
    headers: HeaderMap,
    body: SignUpEmailBody,
) -> Result<SignUpEmailResponse, AuthError> {
    let opts = &ctx.auth.options.email_and_password;

    // Check if email/password sign-up is enabled
    if !opts.enabled || opts.disable_sign_up {
        return Err(AuthError::EmailPasswordSignUpDisabled);
    }

    // Validate email
    let email = body.email.to_lowercase();
    if !is_valid_email(&email) {
        return Err(AuthError::InvalidEmail);
    }

    // Validate password length
    let password = &body.password;
    if password.len() < opts.min_password_length {
        return Err(AuthError::PasswordTooShort);
    }
    if password.len() > opts.max_password_length {
        return Err(AuthError::PasswordTooLong);
    }

    // Check if user already exists
    if ctx.db.find_user_by_email(&email).await?.is_some() {
        if opts.require_email_verification {
            // Return synthetic user to avoid enumeration
            let fake = User::new(generate_id(), email.clone(), body.name.clone());
            return Ok(SignUpEmailResponse { token: None, user: fake });
        }
        return Err(AuthError::UserAlreadyExists);
    }

    // Hash password
    let hash = hash_password(password)
        .map_err(|e| AuthError::InternalError(e.to_string()))?;

    // Create user
    let user_id = generate_id();
    let user = User::new(user_id.clone(), email.clone(), body.name.clone());
    let user = ctx.db.create_user(user).await?;

    // Create account (credential)
    let account = Account::new_credential(generate_id(), user_id.clone(), email.clone(), hash);
    ctx.db.create_account(account).await?;

    // Auto sign-in
    if opts.auto_sign_in && !opts.require_email_verification {
        let ip = headers.get("x-forwarded-for")
            .or_else(|| headers.get("x-real-ip"))
            .and_then(|v| v.to_str().ok())
            .map(String::from);
        let ua = headers.get("user-agent")
            .and_then(|v| v.to_str().ok())
            .map(String::from);
        let remember_me = body.remember_me.unwrap_or(true);
        let session = ctx.db.create_session(&user_id, ip, ua, remember_me).await?;
        return Ok(SignUpEmailResponse { token: Some(session.token), user });
    }

    Ok(SignUpEmailResponse { token: None, user })
}

fn is_valid_email(email: &str) -> bool {
    // Basic email validation
    let parts: Vec<&str> = email.splitn(2, '@').collect();
    if parts.len() != 2 {
        return false;
    }
    let local = parts[0];
    let domain = parts[1];
    !local.is_empty() && domain.contains('.') && !domain.starts_with('.') && !domain.ends_with('.')
}

fn error_response(err: AuthError) -> Response {
    let status = StatusCode::from_u16(err.status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (status, Json(serde_json::json!({ "error": err.to_string(), "code": format!("{:?}", err) }))).into_response()
}

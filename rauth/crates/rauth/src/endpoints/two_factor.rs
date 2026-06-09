use std::sync::Arc;

use axum::{
    extract::State,
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};

use rauth_core::{error::AuthError, models::{two_factor::TwoFactor, verification::Verification}};
use rauth_crypto::{generate_totp_secret, symmetric_encrypt, verify_totp_code, build_otpauth_uri, utils::generate_id};

use crate::{context::AppContext, plugins::two_factor::TwoFactorPlugin};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GenerateSecretResponse {
    pub secret: String,
    pub qr_code_uri: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfirmSetupRequest {
    pub code: String,
    pub secret: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyOtpResponse {
    pub token: String,
    pub user: rauth_core::models::user::User,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyOtpRequest {
    pub code: String,
    pub two_factor_token: String,
    pub trust_device: Option<bool>,
}

async fn current_user_from_headers(ctx: &AppContext, headers: &HeaderMap) -> Result<String, AuthError> {
    let cookie_header = headers
        .get(header::COOKIE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    let cookies = rauth_cookies::utils::parse_cookies(cookie_header);
    let signed = cookies.get("better-auth.session_token").ok_or(AuthError::Unauthorized)?;
    let token = rauth_cookies::utils::unsign_cookie_value(signed, ctx.secret()).map_err(|_| AuthError::Unauthorized)?.ok_or(AuthError::Unauthorized)?;
    let session = ctx.db.find_session(&token).await?.ok_or(AuthError::Unauthorized)?;
    Ok(session.user.id)
}

pub async fn generate_secret(State(ctx): State<Arc<AppContext>>, headers: HeaderMap) -> Response {
    match handle_generate_secret(ctx, headers).await {
        Ok(response) => (StatusCode::OK, Json(response)).into_response(),
        Err(error) => error_response(error),
    }
}

async fn handle_generate_secret(ctx: Arc<AppContext>, headers: HeaderMap) -> Result<GenerateSecretResponse, AuthError> {
    if !ctx.auth.options.two_factor.enabled {
        return Err(AuthError::TwoFactorNotEnabled);
    }

    let user_id = current_user_from_headers(&ctx, &headers).await?;
    if ctx.db.find_two_factor_by_user_id(&user_id).await?.is_some() {
        return Err(AuthError::TwoFactorAlreadyEnabled);
    }

    let secret = generate_totp_secret();
    let user = ctx.db.find_user_by_id(&user_id).await?.ok_or(AuthError::UserNotFound)?;
    let qr_code_uri = build_otpauth_uri(
        &ctx.auth.options.two_factor.issuer,
        &user.email,
        &secret,
        ctx.auth.options.two_factor.otp_digits,
        30,
    );

    Ok(GenerateSecretResponse { secret, qr_code_uri })
}

pub async fn confirm_setup(State(ctx): State<Arc<AppContext>>, headers: HeaderMap, Json(body): Json<ConfirmSetupRequest>) -> Response {
    match handle_confirm_setup(ctx, headers, body).await {
        Ok(_) => (StatusCode::OK, Json(serde_json::json!({ "success": true }))).into_response(),
        Err(error) => error_response(error),
    }
}

async fn handle_confirm_setup(ctx: Arc<AppContext>, headers: HeaderMap, body: ConfirmSetupRequest) -> Result<(), AuthError> {
    let user_id = current_user_from_headers(&ctx, &headers).await?;
    let user = ctx.db.find_user_by_id(&user_id).await?.ok_or(AuthError::UserNotFound)?;

    let valid = verify_totp_code(&body.secret, &body.code, ctx.auth.options.two_factor.otp_digits, TwoFactorPlugin::otp_window(&ctx.auth.options.two_factor))
        .map_err(|_| AuthError::InvalidTwoFactorCode)?;
    if !valid {
        return Err(AuthError::InvalidTwoFactorCode);
    }

    let encrypted_secret = symmetric_encrypt(ctx.secret(), &body.secret).map_err(|e| AuthError::InternalError(e.to_string()))?;
    let now = Utc::now();
    let two_factor = TwoFactor {
        id: generate_id(),
        user_id,
        secret: encrypted_secret,
        verified: true,
        created_at: now,
        updated_at: now,
    };
    ctx.db.create_two_factor(two_factor).await?;

    // Touch verification so the flow can be replay-protected if needed later.
    let verification = Verification {
        id: generate_id(),
        identifier: format!("two-factor-setup:{}", user.id),
        value: user.id,
        expires_at: now + Duration::minutes(10),
        created_at: now,
        updated_at: now,
    };
    let _ = ctx.db.create_verification(verification).await;
    Ok(())
}

pub async fn verify_otp(State(ctx): State<Arc<AppContext>>, headers: HeaderMap, Json(body): Json<VerifyOtpRequest>) -> Response {
    match handle_verify_otp(ctx, headers, body).await {
        Ok(mut response) => {
            response.headers_mut().insert(header::CACHE_CONTROL, header::HeaderValue::from_static("no-store"));
            response
        }
        Err(error) => error_response(error),
    }
}

async fn handle_verify_otp(ctx: Arc<AppContext>, _headers: HeaderMap, body: VerifyOtpRequest) -> Result<Response, AuthError> {
    let identifier = format!("2fa_challenge:{}", body.two_factor_token);
    let challenge = ctx.db.find_verification_by_identifier(&identifier).await?.ok_or(AuthError::InvalidTwoFactorCookie)?;
    let user_id = challenge.value;
    let user = ctx.db.find_user_by_id(&user_id).await?.ok_or(AuthError::UserNotFound)?;
    let two_factor = ctx.db.find_two_factor_by_user_id(&user_id).await?.ok_or(AuthError::TwoFactorNotEnabled)?;
    let secret = rauth_crypto::symmetric_decrypt(ctx.secret(), &two_factor.secret).map_err(|_| AuthError::InternalError("failed to decrypt 2fa secret".to_string()))?;
    let valid = verify_totp_code(&secret, &body.code, ctx.auth.options.two_factor.otp_digits, TwoFactorPlugin::otp_window(&ctx.auth.options.two_factor))
        .map_err(|_| AuthError::InvalidTwoFactorCode)?;
    if !valid {
        return Err(AuthError::InvalidTwoFactorCode);
    }

    let session = ctx.db.create_session(user.id.as_str(), None, None, true).await?;
    let _ = ctx.db.delete_verification_by_identifier(&identifier).await;

    let mut response = (StatusCode::OK, Json(VerifyOtpResponse { token: session.token, user })).into_response();
    if body.trust_device.unwrap_or(false) {
        if let Some(cookie) = TwoFactorPlugin::build_trust_cookie(ctx.secret(), &user_id, &ctx.auth.options.two_factor) {
            response.headers_mut().append(header::SET_COOKIE, header::HeaderValue::from_str(&cookie.to_header_value()).map_err(|e| AuthError::InternalError(e.to_string()))?);
        }
    }
    Ok(response)
}

pub async fn disable_two_factor(State(ctx): State<Arc<AppContext>>, headers: HeaderMap) -> Response {
    match handle_disable_two_factor(ctx, headers).await {
        Ok(_) => (StatusCode::OK, Json(serde_json::json!({ "success": true }))).into_response(),
        Err(error) => error_response(error),
    }
}

async fn handle_disable_two_factor(ctx: Arc<AppContext>, headers: HeaderMap) -> Result<(), AuthError> {
    let user_id = current_user_from_headers(&ctx, &headers).await?;
    ctx.db.delete_two_factor_by_user_id(&user_id).await?;
    Ok(())
}

fn error_response(error: AuthError) -> Response {
    let status = StatusCode::from_u16(error.status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    (status, Json(serde_json::json!({ "error": error.to_string() }))).into_response()
}
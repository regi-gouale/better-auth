use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::{IntoResponse, Redirect, Response},
    Json,
};
use std::sync::Arc;
use serde::Deserialize;
use serde_json::json;
use rauth_core::error::AuthError;
use rauth_crypto::jwt::{sign_jwt, verify_jwt};
use rauth_db::adapter::UpdateUserData;
use crate::context::AppContext;
use rauth_cookies::utils::parse_cookies;

#[derive(Deserialize, serde::Serialize, Clone)]
struct EmailVerificationPayload {
    email: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SendVerificationEmailBody {
    pub email: String,
    pub callback_url: Option<String>,
}

pub async fn send_verification_email(
    State(ctx): State<Arc<AppContext>>,
    Json(body): Json<SendVerificationEmailBody>,
) -> Response {
    let result = handle_send_verification_email(ctx, body).await;
    match result {
        Ok(_) => (StatusCode::OK, Json(json!({ "success": true }))).into_response(),
        Err(e) => {
            let status = StatusCode::from_u16(e.status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            (status, Json(json!({ "error": e.to_string() }))).into_response()
        }
    }
}

async fn handle_send_verification_email(
    ctx: Arc<AppContext>,
    body: SendVerificationEmailBody,
) -> Result<(), AuthError> {
    let send_fn = ctx.auth.options.email_and_password.send_verification_email.as_ref()
        .ok_or(AuthError::InternalError("No verification email sender configured".to_string()))?;

    let user = ctx.db.find_user_by_email(&body.email).await?
        .ok_or(AuthError::UserNotFound)?;

    let token = sign_jwt(
        EmailVerificationPayload { email: body.email.clone() },
        &ctx.auth.secret,
        3600, // 1 hour
    ).map_err(|e| AuthError::InternalError(e.to_string()))?;

    let callback = body.callback_url.as_deref().unwrap_or("/");
    let url = format!("{}/verify-email?token={}&callbackURL={}",
        ctx.auth.base_url, token,
        urlencoding_encode(callback)
    );

    send_fn.send(&user, &url, &token).await
        .map_err(|e| AuthError::InternalError(e.to_string()))?;

    Ok(())
}

fn urlencoding_encode(s: &str) -> String {
    s.chars().map(|c| {
        if c.is_alphanumeric() || c == '-' || c == '_' || c == '.' || c == '~' || c == '/' {
            c.to_string()
        } else {
            format!("%{:02X}", c as u8)
        }
    }).collect()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyEmailQuery {
    pub token: String,
    pub callback_url: Option<String>,
}

pub async fn verify_email(
    State(ctx): State<Arc<AppContext>>,
    Query(query): Query<VerifyEmailQuery>,
) -> Response {
    let callback = query.callback_url.as_deref().unwrap_or("/");

    let claims = match verify_jwt::<EmailVerificationPayload>(&query.token, &ctx.auth.secret) {
        Ok(c) => c,
        Err(_) => return Redirect::temporary(&format!("{}?error=INVALID_TOKEN", callback)).into_response(),
    };

    let email = claims.payload.email;

    match ctx.db.update_user(
        &email, // we need to find by email first
        UpdateUserData { email_verified: Some(true), ..Default::default() }
    ).await {
        Ok(_) => Redirect::temporary(callback).into_response(),
        Err(e) => Redirect::temporary(&format!("{}?error=INTERNAL_ERROR", callback)).into_response(),
    }
}

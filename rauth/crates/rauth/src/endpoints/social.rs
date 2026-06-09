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
use rauth_core::{
    error::AuthError,
    models::{account::Account, user::User},
    plugin::{AuthorizationUrlParams, OAuth2UserInfo, ValidateAuthCodeParams},
};
use rauth_crypto::{
    jwt::{sign_jwt, verify_jwt, JwtClaims},
    utils::generate_id,
};
use crate::context::AppContext;
use rauth_cookies::utils::{parse_cookies, unsign_cookie_value};

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
struct OAuthState {
    pub callback_url: Option<String>,
    pub error_callback_url: Option<String>,
    pub new_user_callback_url: Option<String>,
    pub code_verifier: Option<String>,
    pub provider_id: String,
    pub link: Option<LinkInfo>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
struct LinkInfo {
    pub user_id: String,
    pub email: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignInSocialBody {
    pub provider: String,
    pub callback_url: Option<String>,
    pub new_user_callback_url: Option<String>,
    pub error_callback_url: Option<String>,
    pub disable_redirect: Option<bool>,
    pub scopes: Option<Vec<String>>,
}

pub async fn sign_in_social(
    State(ctx): State<Arc<AppContext>>,
    Json(body): Json<SignInSocialBody>,
) -> Response {
    match handle_sign_in_social(ctx, body).await {
        Ok(resp) => resp,
        Err(e) => {
            let status = StatusCode::from_u16(e.status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            (status, Json(json!({ "error": e.to_string() }))).into_response()
        }
    }
}

async fn handle_sign_in_social(ctx: Arc<AppContext>, body: SignInSocialBody) -> Result<Response, AuthError> {
    let provider = ctx.auth.social_providers.iter()
        .find(|p| p.id() == body.provider)
        .ok_or_else(|| AuthError::ProviderNotFound(body.provider.clone()))?
        .clone();

    let redirect_uri = format!("{}/callback/{}", ctx.auth.base_url, body.provider);

    let state_payload = OAuthState {
        callback_url: body.callback_url,
        error_callback_url: body.error_callback_url,
        new_user_callback_url: body.new_user_callback_url,
        code_verifier: None,
        provider_id: body.provider.clone(),
        link: None,
    };

    let state_jwt = sign_jwt(state_payload, &ctx.auth.secret, 600)
        .map_err(|e| AuthError::InternalError(e.to_string()))?;

    let auth_url = provider.create_authorization_url(AuthorizationUrlParams {
        redirect_uri,
        state: state_jwt,
        code_verifier: None,
        scopes: body.scopes.unwrap_or_default(),
        login_hint: None,
    }).await.map_err(|e| AuthError::InternalError(e.to_string()))?;

    if body.disable_redirect.unwrap_or(false) {
        Ok((StatusCode::OK, Json(json!({
            "redirect": true,
            "url": auth_url.url,
        }))).into_response())
    } else {
        Ok(Redirect::temporary(&auth_url.url).into_response())
    }
}

#[derive(Deserialize)]
pub struct OAuthCallbackQuery {
    pub code: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
    pub state: Option<String>,
}

pub async fn oauth_callback(
    State(ctx): State<Arc<AppContext>>,
    Path(provider_id): Path<String>,
    Query(query): Query<OAuthCallbackQuery>,
) -> Response {
    match handle_oauth_callback(ctx, provider_id, query).await {
        Ok(resp) => resp,
        Err(e) => {
            let status = StatusCode::from_u16(e.status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            (status, Json(json!({ "error": e.to_string() }))).into_response()
        }
    }
}

async fn handle_oauth_callback(
    ctx: Arc<AppContext>,
    provider_id: String,
    query: OAuthCallbackQuery,
) -> Result<Response, AuthError> {
    // Parse state JWT
    let state_str = query.state.as_deref().ok_or(AuthError::OAuthStateMismatch)?;
    let state: JwtClaims<OAuthState> = verify_jwt(state_str, &ctx.auth.secret)
        .map_err(|_| AuthError::OAuthStateMismatch)?;
    let state = state.payload;

    // Handle provider error
    if let Some(error) = &query.error {
        let error_url = state.error_callback_url.as_deref().unwrap_or("/");
        let redirect_url = format!("{}?error={}", error_url, error);
        return Ok(Redirect::temporary(&redirect_url).into_response());
    }

    let code = query.code.ok_or(AuthError::OAuthCodeExchangeFailed)?;

    let provider = ctx.auth.social_providers.iter()
        .find(|p| p.id() == provider_id)
        .ok_or_else(|| AuthError::ProviderNotFound(provider_id.clone()))?
        .clone();

    let redirect_uri = format!("{}/callback/{}", ctx.auth.base_url, provider_id);

    // Exchange code for tokens
    let tokens = provider.validate_authorization_code(ValidateAuthCodeParams {
        code,
        code_verifier: state.code_verifier,
        redirect_uri,
    }).await.map_err(|_| AuthError::OAuthCodeExchangeFailed)?;

    // Get user info
    let user_info = provider.get_user_info(&tokens).await
        .map_err(|e| AuthError::InternalError(e.to_string()))?;

    // Find or create user
    let (user, is_new) = find_or_create_oauth_user(&ctx, &provider_id, &user_info, &tokens).await?;

    // Create session
    let session = ctx.db.create_session(&user.id, None, None, true).await?;

    let callback_url = if is_new {
        state.new_user_callback_url
            .or(state.callback_url)
            .unwrap_or_else(|| "/".to_string())
    } else {
        state.callback_url.unwrap_or_else(|| "/".to_string())
    };

    // Add session token to redirect URL
    let redirect = format!("{}?token={}", callback_url, session.token);
    Ok(Redirect::temporary(&redirect).into_response())
}

async fn find_or_create_oauth_user(
    ctx: &AppContext,
    provider_id: &str,
    user_info: &OAuth2UserInfo,
    tokens: &rauth_core::plugin::OAuth2Tokens,
) -> Result<(User, bool), AuthError> {
    // Check if account already exists
    if let Some(account) = ctx.db.find_account(provider_id, &user_info.id).await? {
        let user = ctx.db.find_user_by_id(&account.user_id).await?
            .ok_or(AuthError::UserNotFound)?;
        return Ok((user, false));
    }

    // Check if user exists by email
    let email = user_info.email.as_deref().unwrap_or("");
    if !email.is_empty() {
        if let Some(user) = ctx.db.find_user_by_email(email).await? {
            // Link account to existing user
            let account = Account {
                id: generate_id(),
                provider_id: provider_id.to_string(),
                account_id: user_info.id.clone(),
                user_id: user.id.clone(),
                access_token: Some(tokens.access_token.clone()),
                refresh_token: tokens.refresh_token.clone(),
                id_token: tokens.id_token.clone(),
                access_token_expires_at: None,
                refresh_token_expires_at: None,
                scope: tokens.scope.clone(),
                password: None,
                created_at: Utc::now(),
                updated_at: Utc::now(),
            };
            ctx.db.create_account(account).await?;
            return Ok((user, false));
        }
    }

    // Create new user
    let user_id = generate_id();
    let name = user_info.name.clone().unwrap_or_else(|| {
        email.split('@').next().unwrap_or("User").to_string()
    });
    let new_user = User {
        id: user_id.clone(),
        email: email.to_lowercase(),
        email_verified: user_info.email_verified.unwrap_or(false),
        name,
        image: user_info.image.clone(),
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };
    let user = ctx.db.create_user(new_user).await?;

    // Create account
    let account = Account {
        id: generate_id(),
        provider_id: provider_id.to_string(),
        account_id: user_info.id.clone(),
        user_id: user_id.clone(),
        access_token: Some(tokens.access_token.clone()),
        refresh_token: tokens.refresh_token.clone(),
        id_token: tokens.id_token.clone(),
        access_token_expires_at: None,
        refresh_token_expires_at: None,
        scope: tokens.scope.clone(),
        password: None,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };
    ctx.db.create_account(account).await?;

    Ok((user, true))
}

pub async fn link_social(
    State(ctx): State<Arc<AppContext>>,
    headers: HeaderMap,
    Json(body): Json<SignInSocialBody>,
) -> Response {
    // Similar to sign_in_social but with link mode
    // TODO: implement full link flow
    sign_in_social(State(ctx), Json(body)).await
}

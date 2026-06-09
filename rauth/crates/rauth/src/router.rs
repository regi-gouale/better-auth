use std::sync::Arc;
use axum::{
    Router,
    routing::{get, post},
};
use crate::context::AppContext;
use crate::endpoints::*;

pub fn build_router(ctx: Arc<AppContext>) -> Router {
    let base = ctx.base_path().to_string();

    let auth_router = Router::new()
        // Health
        .route("/ok", get(health::handler_ok))
        // Sign up
        .route("/sign-up/email", post(sign_up::sign_up_email))
        // Sign in
        .route("/sign-in/email", post(sign_in::sign_in_email))
        // Sign out
        .route("/sign-out", post(sign_out::sign_out))
        // Session
        .route("/get-session", get(get_session::get_session).post(get_session::get_session))
        .route("/list-sessions", get(sessions::list_sessions))
        .route("/revoke-session", post(sessions::revoke_session))
        .route("/revoke-other-sessions", post(sessions::revoke_other_sessions))
        .route("/revoke-sessions", post(sessions::revoke_sessions))
        // User
        .route("/update-user", post(update_user::update_user))
        .route("/change-password", post(update_user::change_password))
        .route("/change-email", post(update_user::change_email))
        .route("/delete-user", post(update_user::delete_user))
        // Two factor
        .route("/two-factor/generate-secret", post(two_factor::generate_secret))
        .route("/two-factor/confirm-setup", post(two_factor::confirm_setup))
        .route("/two-factor/verify-otp", post(two_factor::verify_otp))
        .route("/two-factor/disable", post(two_factor::disable_two_factor))
        // Email verification
        .route("/send-verification-email", post(email_verification::send_verification_email))
        .route("/verify-email", get(email_verification::verify_email))
        // Password reset
        .route("/request-password-reset", post(password_reset::request_password_reset))
        .route("/reset-password", post(password_reset::reset_password))
        .route("/reset-password/:token", get(password_reset::verify_reset_token))
        // Accounts
        .route("/list-accounts", get(accounts::list_accounts))
        .route("/unlink-account", post(accounts::unlink_account))
        // Social
        .route("/sign-in/social", post(social::sign_in_social))
        .route("/callback/:provider", get(social::oauth_callback).post(social::oauth_callback))
        .route("/link-social", post(social::link_social))
        .with_state(ctx.clone());

    Router::new().nest(&base, auth_router)
}

use axum::{
    extract::{Request, State},
    middleware::Next,
    response::Response,
};
use std::sync::Arc;
use rauth_core::models::session::SessionWithUser;
use crate::context::AppContext;
use rauth_cookies::utils::unsign_cookie_value;
use rauth_cookies::utils::parse_cookies;

pub const SESSION_CONTEXT_KEY: &str = "rauth.session";

/// Extract and validate a session from the request cookies.
pub async fn session_middleware(
    State(ctx): State<Arc<AppContext>>,
    mut request: Request,
    next: Next,
) -> Response {
    if let Some(session) = extract_session(&request, &ctx).await {
        request.extensions_mut().insert(session);
    }
    next.run(request).await
}

async fn extract_session(request: &Request, ctx: &AppContext) -> Option<SessionWithUser> {
    let cookie_header = request
        .headers()
        .get("cookie")
        .and_then(|v| v.to_str().ok())?;

    let cookies = parse_cookies(cookie_header);
    let cookie_name = format!("{}.session_token", "better-auth");
    let signed_token = cookies.get(&cookie_name)?;

    let token = unsign_cookie_value(signed_token, ctx.secret()).ok()??;
    ctx.db.find_session(&token).await.ok()?
}

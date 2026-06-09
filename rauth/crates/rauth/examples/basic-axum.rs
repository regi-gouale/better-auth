use std::sync::Arc;

use axum::{response::IntoResponse, routing::get, Json, Router};
use rauth::{rauth, BetterAuthOptions};
use rauth_core::options::{BaseUrlConfig, EmailAndPasswordConfig, SessionConfig};
use rauth_db::sqlite::SqliteAdapter;
use serde_json::json;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let adapter = Arc::new(SqliteAdapter::new("sqlite://./auth.db").await?);
    adapter.run_migrations().await?;

    let options = BetterAuthOptions {
        base_url: BaseUrlConfig::Static("http://localhost:3000".to_string()),
        base_path: "/api/auth".to_string(),
        secret: "replace-this-with-a-strong-32-char-secret".to_string(),
        session: SessionConfig::default(),
        email_and_password: EmailAndPasswordConfig {
            enabled: true,
            ..Default::default()
        },
        ..Default::default()
    };

    let auth = rauth(options, adapter).await?;

    let app = Router::new()
        .route(
            "/",
            get(|| async {
                Json(json!({
                    "name": "rauth example",
                    "routes": "/api/auth/*",
                    "status": "ok",
                }))
                .into_response()
            }),
        )
        .merge(auth.router());

    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await?;
    axum::serve(listener, app).await?;
    Ok(())
}

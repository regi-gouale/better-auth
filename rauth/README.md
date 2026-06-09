# rauth

Rust port of [better-auth](https://github.com/better-auth/better-auth) — a comprehensive, runtime-agnostic authentication framework.

## Workspace structure

```
rauth/
├── Cargo.toml               (workspace)
└── crates/
    ├── rauth-core/          Core types, models, options, plugin traits
    ├── rauth-crypto/        Crypto: HMAC-SHA256, JWT HS256, scrypt, XChaCha20-Poly1305
    ├── rauth-db/            DB abstraction: DbAdapter trait, InternalAdapter, SQLite impl, migrations
    ├── rauth-cookies/       Cookie signing/parsing, chunked session store
    └── rauth/               Main crate: Axum router, all endpoints, OAuth2 providers
```

## Features

| Feature | Status |
|---|---|
| Email/Password sign-up | ✅ |
| Email/Password sign-in | ✅ |
| Sign-out | ✅ |
| Get session | ✅ |
| List/revoke sessions | ✅ |
| Update user | ✅ |
| Change password | ✅ |
| Password reset | ✅ |
| Email verification | ✅ |
| List/unlink accounts | ✅ |
| OAuth2 (GitHub, Google) | ✅ |
| Link social | ✅ |
| Rate limiting (in-memory) | ✅ |
| CSRF / origin check | ✅ |
| SQLite adapter | ✅ |
| PostgreSQL adapter | 🚧 |
| Plugin system | 🚧 |
| 2FA plugin | 🚧 |

## Quick start

```rust
use std::sync::Arc;
use axum::Router;
use rauth::{rauth, BetterAuthOptions};
use rauth_core::options::{BaseUrlConfig, EmailAndPasswordConfig, SessionConfig};
use rauth_db::sqlite::SqliteAdapter;

#[tokio::main]
async fn main() {
    let adapter = Arc::new(
        SqliteAdapter::new("sqlite://./auth.db").await.unwrap()
    );
    adapter.run_migrations().await.unwrap();

    let options = BetterAuthOptions {
        base_url: BaseUrlConfig::Static("http://localhost:3000".to_string()),
        secret: "my-super-secret-key-at-least-32-chars".to_string(),
        email_and_password: EmailAndPasswordConfig {
            enabled: true,
            ..Default::default()
        },
        ..Default::default()
    };

    let auth = rauth(options, adapter).await.unwrap();

    let app = Router::new().merge(auth.router());

    let listener = tokio::net::TcpListener::bind("0.0.0.0:3000").await.unwrap();
    axum::serve(listener, app).await.unwrap();
}
```

    ## Example app

    The workspace also includes a runnable sample app at [crates/rauth/examples/basic-axum.rs](crates/rauth/examples/basic-axum.rs).

    Run it with:

    ```bash
    cd rauth
    cargo run --example basic-axum
    ```

## API Endpoints

All endpoints are mounted under `/api/auth` by default.

| Method | Path | Description |
|---|---|---|
| GET | `/api/auth/ok` | Health check |
| POST | `/api/auth/sign-up/email` | Register with email/password |
| POST | `/api/auth/sign-in/email` | Sign in with email/password |
| POST | `/api/auth/sign-out` | Sign out |
| GET/POST | `/api/auth/get-session` | Get current session |
| GET | `/api/auth/list-sessions` | List active sessions |
| POST | `/api/auth/revoke-session` | Revoke a session by token |
| POST | `/api/auth/revoke-other-sessions` | Revoke all other sessions |
| POST | `/api/auth/revoke-sessions` | Revoke all sessions |
| POST | `/api/auth/update-user` | Update user profile |
| POST | `/api/auth/change-password` | Change password |
| POST | `/api/auth/change-email` | Change email |
| POST | `/api/auth/delete-user` | Delete account |
| POST | `/api/auth/send-verification-email` | Send email verification |
| GET | `/api/auth/verify-email` | Verify email token |
| POST | `/api/auth/request-password-reset` | Request password reset |
| GET | `/api/auth/reset-password/:token` | Validate reset token |
| POST | `/api/auth/reset-password` | Reset password |
| GET | `/api/auth/list-accounts` | List linked accounts |
| POST | `/api/auth/unlink-account` | Unlink a social account |
| POST | `/api/auth/sign-in/social` | Start OAuth2 flow |
| GET/POST | `/api/auth/callback/:provider` | OAuth2 callback |
| POST | `/api/auth/link-social` | Link a social account |

## Crypto

- Passwords: **scrypt** (PHC string format, compatible with `better-auth`)
- Cookie signatures: **HMAC-SHA256**
- JWT: **HS256** (jsonwebtoken crate)
- Symmetric encryption: **XChaCha20-Poly1305**

## Building

```bash
cd rauth
cargo build
cargo test
```

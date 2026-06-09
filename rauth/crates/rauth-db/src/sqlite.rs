use std::sync::Arc;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use sqlx::{Row, SqlitePool};
use rauth_core::models::{
    account::Account,
    rate_limit::RateLimit,
    session::Session,
    two_factor::TwoFactor,
    user::User,
    verification::Verification,
};
use crate::adapter::{DbAdapter, DbAdapterError, SessionWithUser, UpdateAccountData, UpdateSessionData, UpdateTwoFactorData, UpdateUserData};

pub struct SqliteAdapter {
    pool: Arc<SqlitePool>,
}

impl SqliteAdapter {
    pub async fn new(database_url: &str) -> Result<Self, sqlx::Error> {
        let pool = SqlitePool::connect(database_url).await?;
        Ok(Self { pool: Arc::new(pool) })
    }

    pub async fn run_migrations(&self) -> Result<(), sqlx::Error> {
        sqlx::query(crate::migrations::SQLITE_MIGRATIONS)
            .execute(self.pool.as_ref())
            .await?;
        Ok(())
    }
}

fn parse_datetime(s: &str) -> DateTime<Utc> {
    s.parse::<DateTime<Utc>>().unwrap_or_else(|_| Utc::now())
}

#[async_trait]
impl DbAdapter for SqliteAdapter {
    async fn create_user(&self, user: User) -> Result<User, DbAdapterError> {
        sqlx::query(
            r#"INSERT INTO "user" (id, email, email_verified, name, image, created_at, updated_at)
               VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)"#,
        )
        .bind(&user.id)
        .bind(&user.email)
        .bind(user.email_verified as i32)
        .bind(&user.name)
        .bind(&user.image)
        .bind(user.created_at.to_rfc3339())
        .bind(user.updated_at.to_rfc3339())
        .execute(self.pool.as_ref())
        .await
        .map_err(|e| {
            if e.to_string().contains("UNIQUE") {
                DbAdapterError::DuplicateKey("email".to_string())
            } else {
                DbAdapterError::Db(e.to_string())
            }
        })?;
        Ok(user)
    }

    async fn find_user_by_id(&self, id: &str) -> Result<Option<User>, DbAdapterError> {
        let row = sqlx::query(r#"SELECT * FROM "user" WHERE id = ?1"#)
            .bind(id)
            .fetch_optional(self.pool.as_ref())
            .await
            .map_err(|e| DbAdapterError::Db(e.to_string()))?;
        Ok(row.map(|r| User {
            id: r.get("id"),
            email: r.get("email"),
            email_verified: r.get::<i32, _>("email_verified") != 0,
            name: r.get("name"),
            image: r.get("image"),
            created_at: parse_datetime(r.get("created_at")),
            updated_at: parse_datetime(r.get("updated_at")),
        }))
    }

    async fn find_user_by_email(&self, email: &str) -> Result<Option<User>, DbAdapterError> {
        let row = sqlx::query(r#"SELECT * FROM "user" WHERE email = ?1"#)
            .bind(email.to_lowercase())
            .fetch_optional(self.pool.as_ref())
            .await
            .map_err(|e| DbAdapterError::Db(e.to_string()))?;
        Ok(row.map(|r| User {
            id: r.get("id"),
            email: r.get("email"),
            email_verified: r.get::<i32, _>("email_verified") != 0,
            name: r.get("name"),
            image: r.get("image"),
            created_at: parse_datetime(r.get("created_at")),
            updated_at: parse_datetime(r.get("updated_at")),
        }))
    }

    async fn update_user(&self, id: &str, data: UpdateUserData) -> Result<User, DbAdapterError> {
        if let Some(name) = &data.name {
            sqlx::query(r#"UPDATE "user" SET name = ?1, updated_at = ?2 WHERE id = ?3"#)
                .bind(name)
                .bind(Utc::now().to_rfc3339())
                .bind(id)
                .execute(self.pool.as_ref())
                .await
                .map_err(|e| DbAdapterError::Db(e.to_string()))?;
        }
        if let Some(email) = &data.email {
            sqlx::query(r#"UPDATE "user" SET email = ?1, updated_at = ?2 WHERE id = ?3"#)
                .bind(email)
                .bind(Utc::now().to_rfc3339())
                .bind(id)
                .execute(self.pool.as_ref())
                .await
                .map_err(|e| DbAdapterError::Db(e.to_string()))?;
        }
        if let Some(verified) = data.email_verified {
            sqlx::query(r#"UPDATE "user" SET email_verified = ?1, updated_at = ?2 WHERE id = ?3"#)
                .bind(verified as i32)
                .bind(Utc::now().to_rfc3339())
                .bind(id)
                .execute(self.pool.as_ref())
                .await
                .map_err(|e| DbAdapterError::Db(e.to_string()))?;
        }
        self.find_user_by_id(id).await?.ok_or(DbAdapterError::NotFound)
    }

    async fn delete_user(&self, id: &str) -> Result<(), DbAdapterError> {
        sqlx::query(r#"DELETE FROM "user" WHERE id = ?1"#)
            .bind(id)
            .execute(self.pool.as_ref())
            .await
            .map_err(|e| DbAdapterError::Db(e.to_string()))?;
        Ok(())
    }

    async fn create_session(&self, session: Session) -> Result<Session, DbAdapterError> {
        sqlx::query(
            r#"INSERT INTO "session" (id, user_id, token, expires_at, ip_address, user_agent, created_at, updated_at)
               VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)"#,
        )
        .bind(&session.id)
        .bind(&session.user_id)
        .bind(&session.token)
        .bind(session.expires_at.to_rfc3339())
        .bind(&session.ip_address)
        .bind(&session.user_agent)
        .bind(session.created_at.to_rfc3339())
        .bind(session.updated_at.to_rfc3339())
        .execute(self.pool.as_ref())
        .await
        .map_err(|e| DbAdapterError::Db(e.to_string()))?;
        Ok(session)
    }

    async fn find_session_by_token(&self, token: &str) -> Result<Option<SessionWithUser>, DbAdapterError> {
        let row = sqlx::query(
            r#"SELECT s.id as s_id, s.user_id, s.token, s.expires_at, s.ip_address, s.user_agent,
                      s.created_at as s_created_at, s.updated_at as s_updated_at,
                      u.id as u_id, u.email, u.email_verified, u.name, u.image,
                      u.created_at as u_created_at, u.updated_at as u_updated_at
               FROM "session" s
               JOIN "user" u ON s.user_id = u.id
               WHERE s.token = ?1"#,
        )
        .bind(token)
        .fetch_optional(self.pool.as_ref())
        .await
        .map_err(|e| DbAdapterError::Db(e.to_string()))?;

        Ok(row.map(|r| SessionWithUser {
            session: Session {
                id: r.get("s_id"),
                user_id: r.get("user_id"),
                token: r.get("token"),
                expires_at: parse_datetime(r.get("expires_at")),
                ip_address: r.get("ip_address"),
                user_agent: r.get("user_agent"),
                created_at: parse_datetime(r.get("s_created_at")),
                updated_at: parse_datetime(r.get("s_updated_at")),
            },
            user: User {
                id: r.get("u_id"),
                email: r.get("email"),
                email_verified: r.get::<i32, _>("email_verified") != 0,
                name: r.get("name"),
                image: r.get("image"),
                created_at: parse_datetime(r.get("u_created_at")),
                updated_at: parse_datetime(r.get("u_updated_at")),
            },
        }))
    }

    async fn find_sessions_by_user_id(&self, user_id: &str) -> Result<Vec<Session>, DbAdapterError> {
        let rows = sqlx::query(r#"SELECT * FROM "session" WHERE user_id = ?1"#)
            .bind(user_id)
            .fetch_all(self.pool.as_ref())
            .await
            .map_err(|e| DbAdapterError::Db(e.to_string()))?;
        Ok(rows.into_iter().map(|r| Session {
            id: r.get("id"),
            user_id: r.get("user_id"),
            token: r.get("token"),
            expires_at: parse_datetime(r.get("expires_at")),
            ip_address: r.get("ip_address"),
            user_agent: r.get("user_agent"),
            created_at: parse_datetime(r.get("created_at")),
            updated_at: parse_datetime(r.get("updated_at")),
        }).collect())
    }

    async fn update_session(&self, id: &str, data: UpdateSessionData) -> Result<Session, DbAdapterError> {
        if let Some(expires_at) = data.expires_at {
            sqlx::query(r#"UPDATE "session" SET expires_at = ?1, updated_at = ?2 WHERE id = ?3"#)
                .bind(expires_at.to_rfc3339())
                .bind(Utc::now().to_rfc3339())
                .bind(id)
                .execute(self.pool.as_ref())
                .await
                .map_err(|e| DbAdapterError::Db(e.to_string()))?;
        }
        let row = sqlx::query(r#"SELECT * FROM "session" WHERE id = ?1"#)
            .bind(id)
            .fetch_one(self.pool.as_ref())
            .await
            .map_err(|e| DbAdapterError::Db(e.to_string()))?;
        Ok(Session {
            id: row.get("id"),
            user_id: row.get("user_id"),
            token: row.get("token"),
            expires_at: parse_datetime(row.get("expires_at")),
            ip_address: row.get("ip_address"),
            user_agent: row.get("user_agent"),
            created_at: parse_datetime(row.get("created_at")),
            updated_at: parse_datetime(row.get("updated_at")),
        })
    }

    async fn delete_session(&self, id: &str) -> Result<(), DbAdapterError> {
        sqlx::query(r#"DELETE FROM "session" WHERE id = ?1"#)
            .bind(id)
            .execute(self.pool.as_ref())
            .await
            .map_err(|e| DbAdapterError::Db(e.to_string()))?;
        Ok(())
    }

    async fn delete_sessions_by_user_id(&self, user_id: &str) -> Result<(), DbAdapterError> {
        sqlx::query(r#"DELETE FROM "session" WHERE user_id = ?1"#)
            .bind(user_id)
            .execute(self.pool.as_ref())
            .await
            .map_err(|e| DbAdapterError::Db(e.to_string()))?;
        Ok(())
    }

    async fn delete_sessions_by_user_id_except(&self, user_id: &str, session_id: &str) -> Result<(), DbAdapterError> {
        sqlx::query(r#"DELETE FROM "session" WHERE user_id = ?1 AND id != ?2"#)
            .bind(user_id)
            .bind(session_id)
            .execute(self.pool.as_ref())
            .await
            .map_err(|e| DbAdapterError::Db(e.to_string()))?;
        Ok(())
    }

    async fn create_account(&self, account: Account) -> Result<Account, DbAdapterError> {
        sqlx::query(
            r#"INSERT INTO "account" (id, provider_id, account_id, user_id, access_token, refresh_token, id_token, access_token_expires_at, refresh_token_expires_at, scope, password, created_at, updated_at)
               VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)"#,
        )
        .bind(&account.id)
        .bind(&account.provider_id)
        .bind(&account.account_id)
        .bind(&account.user_id)
        .bind(&account.access_token)
        .bind(&account.refresh_token)
        .bind(&account.id_token)
        .bind(account.access_token_expires_at.map(|d| d.to_rfc3339()))
        .bind(account.refresh_token_expires_at.map(|d| d.to_rfc3339()))
        .bind(&account.scope)
        .bind(&account.password)
        .bind(account.created_at.to_rfc3339())
        .bind(account.updated_at.to_rfc3339())
        .execute(self.pool.as_ref())
        .await
        .map_err(|e| DbAdapterError::Db(e.to_string()))?;
        Ok(account)
    }

    async fn find_account(&self, provider_id: &str, account_id: &str) -> Result<Option<Account>, DbAdapterError> {
        let row = sqlx::query(r#"SELECT * FROM "account" WHERE provider_id = ?1 AND account_id = ?2"#)
            .bind(provider_id)
            .bind(account_id)
            .fetch_optional(self.pool.as_ref())
            .await
            .map_err(|e| DbAdapterError::Db(e.to_string()))?;
        Ok(row.map(|r| Account {
            id: r.get("id"),
            provider_id: r.get("provider_id"),
            account_id: r.get("account_id"),
            user_id: r.get("user_id"),
            access_token: r.get("access_token"),
            refresh_token: r.get("refresh_token"),
            id_token: r.get("id_token"),
            access_token_expires_at: r.get::<Option<String>, _>("access_token_expires_at").map(|s| parse_datetime(&s)),
            refresh_token_expires_at: r.get::<Option<String>, _>("refresh_token_expires_at").map(|s| parse_datetime(&s)),
            scope: r.get("scope"),
            password: r.get("password"),
            created_at: parse_datetime(r.get("created_at")),
            updated_at: parse_datetime(r.get("updated_at")),
        }))
    }

    async fn find_accounts_by_user_id(&self, user_id: &str) -> Result<Vec<Account>, DbAdapterError> {
        let rows = sqlx::query(r#"SELECT * FROM "account" WHERE user_id = ?1"#)
            .bind(user_id)
            .fetch_all(self.pool.as_ref())
            .await
            .map_err(|e| DbAdapterError::Db(e.to_string()))?;
        Ok(rows.into_iter().map(|r| Account {
            id: r.get("id"),
            provider_id: r.get("provider_id"),
            account_id: r.get("account_id"),
            user_id: r.get("user_id"),
            access_token: r.get("access_token"),
            refresh_token: r.get("refresh_token"),
            id_token: r.get("id_token"),
            access_token_expires_at: r.get::<Option<String>, _>("access_token_expires_at").map(|s| parse_datetime(&s)),
            refresh_token_expires_at: r.get::<Option<String>, _>("refresh_token_expires_at").map(|s| parse_datetime(&s)),
            scope: r.get("scope"),
            password: r.get("password"),
            created_at: parse_datetime(r.get("created_at")),
            updated_at: parse_datetime(r.get("updated_at")),
        }).collect())
    }

    async fn update_account(&self, id: &str, data: UpdateAccountData) -> Result<Account, DbAdapterError> {
        let now = Utc::now().to_rfc3339();
        if let Some(pw) = data.password {
            sqlx::query(r#"UPDATE "account" SET password = ?1, updated_at = ?2 WHERE id = ?3"#)
                .bind(pw)
                .bind(&now)
                .bind(id)
                .execute(self.pool.as_ref())
                .await
                .map_err(|e| DbAdapterError::Db(e.to_string()))?;
        }
        let row = sqlx::query(r#"SELECT * FROM "account" WHERE id = ?1"#)
            .bind(id)
            .fetch_one(self.pool.as_ref())
            .await
            .map_err(|e| DbAdapterError::Db(e.to_string()))?;
        Ok(Account {
            id: row.get("id"),
            provider_id: row.get("provider_id"),
            account_id: row.get("account_id"),
            user_id: row.get("user_id"),
            access_token: row.get("access_token"),
            refresh_token: row.get("refresh_token"),
            id_token: row.get("id_token"),
            access_token_expires_at: row.get::<Option<String>, _>("access_token_expires_at").map(|s| parse_datetime(&s)),
            refresh_token_expires_at: row.get::<Option<String>, _>("refresh_token_expires_at").map(|s| parse_datetime(&s)),
            scope: row.get("scope"),
            password: row.get("password"),
            created_at: parse_datetime(row.get("created_at")),
            updated_at: parse_datetime(row.get("updated_at")),
        })
    }

    async fn delete_account(&self, provider_id: &str, account_id: &str) -> Result<(), DbAdapterError> {
        sqlx::query(r#"DELETE FROM "account" WHERE provider_id = ?1 AND account_id = ?2"#)
            .bind(provider_id)
            .bind(account_id)
            .execute(self.pool.as_ref())
            .await
            .map_err(|e| DbAdapterError::Db(e.to_string()))?;
        Ok(())
    }

    async fn create_verification(&self, v: Verification) -> Result<Verification, DbAdapterError> {
        sqlx::query(
            r#"INSERT INTO "verification" (id, identifier, value, expires_at, created_at, updated_at)
               VALUES (?1, ?2, ?3, ?4, ?5, ?6)"#,
        )
        .bind(&v.id)
        .bind(&v.identifier)
        .bind(&v.value)
        .bind(v.expires_at.to_rfc3339())
        .bind(v.created_at.to_rfc3339())
        .bind(v.updated_at.to_rfc3339())
        .execute(self.pool.as_ref())
        .await
        .map_err(|e| DbAdapterError::Db(e.to_string()))?;
        Ok(v)
    }

    async fn find_verification_by_identifier(&self, identifier: &str) -> Result<Option<Verification>, DbAdapterError> {
        let row = sqlx::query(r#"SELECT * FROM "verification" WHERE identifier = ?1"#)
            .bind(identifier)
            .fetch_optional(self.pool.as_ref())
            .await
            .map_err(|e| DbAdapterError::Db(e.to_string()))?;
        Ok(row.map(|r| Verification {
            id: r.get("id"),
            identifier: r.get("identifier"),
            value: r.get("value"),
            expires_at: parse_datetime(r.get("expires_at")),
            created_at: parse_datetime(r.get("created_at")),
            updated_at: parse_datetime(r.get("updated_at")),
        }))
    }

    async fn delete_verification_by_identifier(&self, identifier: &str) -> Result<(), DbAdapterError> {
        sqlx::query(r#"DELETE FROM "verification" WHERE identifier = ?1"#)
            .bind(identifier)
            .execute(self.pool.as_ref())
            .await
            .map_err(|e| DbAdapterError::Db(e.to_string()))?;
        Ok(())
    }

    async fn delete_expired_verifications(&self) -> Result<(), DbAdapterError> {
        sqlx::query(r#"DELETE FROM "verification" WHERE expires_at < ?1"#)
            .bind(Utc::now().to_rfc3339())
            .execute(self.pool.as_ref())
            .await
            .map_err(|e| DbAdapterError::Db(e.to_string()))?;
        Ok(())
    }

    async fn create_two_factor(&self, two_factor: TwoFactor) -> Result<TwoFactor, DbAdapterError> {
        sqlx::query(
            r#"INSERT INTO "two_factor" (id, user_id, secret, verified, created_at, updated_at)
               VALUES (?1, ?2, ?3, ?4, ?5, ?6)"#,
        )
        .bind(&two_factor.id)
        .bind(&two_factor.user_id)
        .bind(&two_factor.secret)
        .bind(two_factor.verified as i32)
        .bind(two_factor.created_at.to_rfc3339())
        .bind(two_factor.updated_at.to_rfc3339())
        .execute(self.pool.as_ref())
        .await
        .map_err(|e| DbAdapterError::Db(e.to_string()))?;
        Ok(two_factor)
    }

    async fn find_two_factor_by_user_id(&self, user_id: &str) -> Result<Option<TwoFactor>, DbAdapterError> {
        let row = sqlx::query(r#"SELECT * FROM "two_factor" WHERE user_id = ?1"#)
            .bind(user_id)
            .fetch_optional(self.pool.as_ref())
            .await
            .map_err(|e| DbAdapterError::Db(e.to_string()))?;
        Ok(row.map(|r| TwoFactor {
            id: r.get("id"),
            user_id: r.get("user_id"),
            secret: r.get("secret"),
            verified: r.get::<i32, _>("verified") != 0,
            created_at: parse_datetime(r.get("created_at")),
            updated_at: parse_datetime(r.get("updated_at")),
        }))
    }

    async fn update_two_factor(&self, id: &str, data: UpdateTwoFactorData) -> Result<TwoFactor, DbAdapterError> {
        if let Some(secret) = data.secret {
            sqlx::query(r#"UPDATE "two_factor" SET secret = ?1, updated_at = ?2 WHERE id = ?3"#)
                .bind(secret)
                .bind(Utc::now().to_rfc3339())
                .bind(id)
                .execute(self.pool.as_ref())
                .await
                .map_err(|e| DbAdapterError::Db(e.to_string()))?;
        }
        if let Some(verified) = data.verified {
            sqlx::query(r#"UPDATE "two_factor" SET verified = ?1, updated_at = ?2 WHERE id = ?3"#)
                .bind(verified as i32)
                .bind(Utc::now().to_rfc3339())
                .bind(id)
                .execute(self.pool.as_ref())
                .await
                .map_err(|e| DbAdapterError::Db(e.to_string()))?;
        }
        let row = sqlx::query(r#"SELECT * FROM "two_factor" WHERE id = ?1"#)
            .bind(id)
            .fetch_one(self.pool.as_ref())
            .await
            .map_err(|e| DbAdapterError::Db(e.to_string()))?;
        Ok(TwoFactor {
            id: row.get("id"),
            user_id: row.get("user_id"),
            secret: row.get("secret"),
            verified: row.get::<i32, _>("verified") != 0,
            created_at: parse_datetime(row.get("created_at")),
            updated_at: parse_datetime(row.get("updated_at")),
        })
    }

    async fn delete_two_factor_by_user_id(&self, user_id: &str) -> Result<(), DbAdapterError> {
        sqlx::query(r#"DELETE FROM "two_factor" WHERE user_id = ?1"#)
            .bind(user_id)
            .execute(self.pool.as_ref())
            .await
            .map_err(|e| DbAdapterError::Db(e.to_string()))?;
        Ok(())
    }

    async fn get_rate_limit(&self, key: &str) -> Result<Option<RateLimit>, DbAdapterError> {
        let row = sqlx::query(r#"SELECT * FROM "rate_limit" WHERE key = ?1"#)
            .bind(key)
            .fetch_optional(self.pool.as_ref())
            .await
            .map_err(|e| DbAdapterError::Db(e.to_string()))?;
        Ok(row.map(|r| RateLimit {
            id: r.get("id"),
            key: r.get("key"),
            count: r.get("count"),
            last_request: parse_datetime(r.get("last_request")),
        }))
    }

    async fn upsert_rate_limit(&self, key: &str, count: i64, window_start: DateTime<Utc>) -> Result<RateLimit, DbAdapterError> {
        let id = rauth_crypto::utils::generate_id();
        sqlx::query(
            r#"INSERT INTO "rate_limit" (id, key, count, last_request)
               VALUES (?1, ?2, ?3, ?4)
               ON CONFLICT(key) DO UPDATE SET count = excluded.count, last_request = excluded.last_request"#,
        )
        .bind(&id)
        .bind(key)
        .bind(count)
        .bind(window_start.to_rfc3339())
        .execute(self.pool.as_ref())
        .await
        .map_err(|e| DbAdapterError::Db(e.to_string()))?;
        Ok(RateLimit { id, key: key.to_string(), count, last_request: window_start })
    }

    async fn delete_rate_limit(&self, key: &str) -> Result<(), DbAdapterError> {
        sqlx::query(r#"DELETE FROM "rate_limit" WHERE key = ?1"#)
            .bind(key)
            .execute(self.pool.as_ref())
            .await
            .map_err(|e| DbAdapterError::Db(e.to_string()))?;
        Ok(())
    }
}

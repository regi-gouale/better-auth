use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use chrono::{Duration, Utc};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum JwtError {
    #[error("JWT encoding failed: {0}")]
    EncodingFailed(String),
    #[error("JWT decoding failed: {0}")]
    DecodingFailed(String),
    #[error("JWT expired")]
    Expired,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwtClaims<T: Serialize + Clone> {
    pub sub: Option<String>,
    pub iat: i64,
    pub exp: i64,
    #[serde(flatten)]
    pub payload: T,
}

impl<T: Serialize + Clone> JwtClaims<T> {
    pub fn new(payload: T, expires_in_secs: i64) -> Self {
        let now = Utc::now();
        Self {
            sub: None,
            iat: now.timestamp(),
            exp: (now + Duration::seconds(expires_in_secs)).timestamp(),
            payload,
        }
    }
}

/// Sign a JWT with HS256
pub fn sign_jwt<T: Serialize + Clone>(
    payload: T,
    secret: &str,
    expires_in_secs: i64,
) -> Result<String, JwtError> {
    let claims = JwtClaims::new(payload, expires_in_secs);
    let header = Header::new(Algorithm::HS256);
    encode(&header, &claims, &EncodingKey::from_secret(secret.as_bytes()))
        .map_err(|e| JwtError::EncodingFailed(e.to_string()))
}

/// Verify and decode a JWT signed with HS256
pub fn verify_jwt<T: Serialize + DeserializeOwned + Clone>(
    token: &str,
    secret: &str,
) -> Result<JwtClaims<T>, JwtError> {
    let mut validation = Validation::new(Algorithm::HS256);
    validation.leeway = 15; // 15 second clock tolerance
    decode::<JwtClaims<T>>(
        token,
        &DecodingKey::from_secret(secret.as_bytes()),
        &validation,
    )
    .map(|data| data.claims)
    .map_err(|e| {
        if e.kind() == &jsonwebtoken::errors::ErrorKind::ExpiredSignature {
            JwtError::Expired
        } else {
            JwtError::DecodingFailed(e.to_string())
        }
    })
}

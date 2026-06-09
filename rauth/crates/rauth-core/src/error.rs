use thiserror::Error;

#[derive(Debug, Error, Clone, serde::Serialize)]
#[serde(tag = "code", content = "message")]
pub enum AuthError {
    // Email/Password
    #[error("Email and password sign up is disabled")]
    EmailPasswordSignUpDisabled,
    #[error("Invalid email address")]
    InvalidEmail,
    #[error("Invalid password")]
    InvalidPassword,
    #[error("Password is too short")]
    PasswordTooShort,
    #[error("Password is too long")]
    PasswordTooLong,
    #[error("User already exists")]
    UserAlreadyExists,
    #[error("Invalid email or password")]
    InvalidEmailOrPassword,

    // Session
    #[error("Session not found")]
    SessionNotFound,
    #[error("Session expired")]
    SessionExpired,
    #[error("Unauthorized")]
    Unauthorized,

    // OAuth
    #[error("OAuth provider not found: {0}")]
    ProviderNotFound(String),
    #[error("OAuth state mismatch")]
    OAuthStateMismatch,
    #[error("OAuth code exchange failed")]
    OAuthCodeExchangeFailed,

    // CSRF
    #[error("CSRF validation failed")]
    CsrfValidationFailed,
    #[error("Origin not trusted")]
    OriginNotTrusted,

    // Token
    #[error("Invalid token")]
    InvalidToken,
    #[error("Token expired")]
    TokenExpired,

    // User
    #[error("User not found")]
    UserNotFound,
    #[error("Email not verified")]
    EmailNotVerified,
    #[error("Cannot unlink last account")]
    CannotDeleteLastAccount,

    // Two factor
    #[error("Two factor authentication required")]
    TwoFactorRequired,
    #[error("Invalid two factor code")]
    InvalidTwoFactorCode,
    #[error("Two factor authentication is not enabled")]
    TwoFactorNotEnabled,
    #[error("Two factor authentication is already enabled")]
    TwoFactorAlreadyEnabled,
    #[error("Invalid two factor verification cookie")]
    InvalidTwoFactorCookie,

    // Rate Limit
    #[error("Too many requests")]
    TooManyRequests,

    // DB
    #[error("Database error: {0}")]
    DatabaseError(String),

    // Internal
    #[error("Internal server error: {0}")]
    InternalError(String),

    #[error("Not found")]
    NotFound,
}

impl AuthError {
    pub fn status_code(&self) -> u16 {
        match self {
            AuthError::Unauthorized | AuthError::CsrfValidationFailed | AuthError::OriginNotTrusted => 401,
            AuthError::UserAlreadyExists | AuthError::InvalidEmail | AuthError::InvalidPassword
            | AuthError::PasswordTooShort | AuthError::PasswordTooLong | AuthError::InvalidEmailOrPassword => 422,
            AuthError::InvalidTwoFactorCode => 422,
            AuthError::TooManyRequests => 429,
            AuthError::NotFound | AuthError::UserNotFound | AuthError::SessionNotFound => 404,
            AuthError::SessionExpired | AuthError::InvalidToken | AuthError::TokenExpired | AuthError::OAuthStateMismatch => 401,
            AuthError::EmailPasswordSignUpDisabled => 403,
            AuthError::CannotDeleteLastAccount => 400,
            AuthError::TwoFactorRequired | AuthError::TwoFactorNotEnabled | AuthError::TwoFactorAlreadyEnabled | AuthError::InvalidTwoFactorCookie => 401,
            _ => 500,
        }
    }
}

use hmac::{Hmac, Mac};
use sha2::Sha256;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum HmacError {
    #[error("HMAC creation failed")]
    CreationFailed,
    #[error("Signature verification failed")]
    VerificationFailed,
}

/// Create an HMAC-SHA256 signature for `value` using `secret`.
/// Returns a URL-safe base64 encoded signature.
pub fn make_signature(value: &str, secret: &str) -> Result<String, HmacError> {
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .map_err(|_| HmacError::CreationFailed)?;
    mac.update(value.as_bytes());
    let result = mac.finalize();
    Ok(URL_SAFE_NO_PAD.encode(result.into_bytes()))
}

/// Verify an HMAC-SHA256 signature. Uses constant-time comparison.
pub fn verify_signature(value: &str, signature: &str, secret: &str) -> Result<bool, HmacError> {
    let expected = make_signature(value, secret)?;
    // Constant-time comparison
    Ok(constant_time_eq(expected.as_bytes(), signature.as_bytes()))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut result = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        result |= x ^ y;
    }
    result == 0
}

/// Sign a cookie value: returns "value.signature"
pub fn sign_cookie(value: &str, secret: &str) -> Result<String, HmacError> {
    let sig = make_signature(value, secret)?;
    Ok(format!("{}.{}", value, sig))
}

/// Verify and unsign a cookie value.
/// Expects format "value.signature". Returns the original value if valid.
pub fn unsign_cookie(signed: &str, secret: &str) -> Result<Option<String>, HmacError> {
    let dot_pos = signed.rfind('.');
    let Some(pos) = dot_pos else {
        return Ok(None);
    };
    let value = &signed[..pos];
    let sig = &signed[pos + 1..];
    let expected = make_signature(value, secret)?;
    if constant_time_eq(expected.as_bytes(), sig.as_bytes()) {
        Ok(Some(value.to_string()))
    } else {
        Ok(None)
    }
}

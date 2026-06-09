use std::time::{SystemTime, UNIX_EPOCH};

use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use sha1::Sha1;
use thiserror::Error;

type HmacSha1 = Hmac<Sha1>;

#[derive(Debug, Error)]
pub enum OtpError {
    #[error("invalid otp secret")]
    InvalidSecret,
    #[error("invalid otp code")]
    InvalidCode,
    #[error("time error")]
    TimeError,
}

pub fn generate_totp_secret() -> String {
    let mut bytes = [0u8; 20];
    OsRng.fill_bytes(&mut bytes);
    BASE32_NOPAD.encode(&bytes)
}

pub fn build_otpauth_uri(issuer: &str, account_name: &str, secret: &str, digits: usize, period: u64) -> String {
    format!(
        "otpauth://totp/{}:{}?secret={}&issuer={}&digits={}&period={}",
        url_encode(issuer),
        url_encode(account_name),
        secret,
        url_encode(issuer),
        digits,
        period,
    )
}

pub fn verify_totp_code(secret: &str, code: &str, digits: usize, window: i64) -> Result<bool, OtpError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| OtpError::TimeError)?
        .as_secs() as i64;
    let counter = now / 30;

    for offset in -window..=window {
        if totp_at_counter(secret, counter + offset, digits)? == code {
            return Ok(true);
        }
    }

    Ok(false)
}

fn totp_at_counter(secret: &str, counter: i64, digits: usize) -> Result<String, OtpError> {
    let key = BASE32_NOPAD.decode(secret.as_bytes()).map_err(|_| OtpError::InvalidSecret)?;
    let mut mac = HmacSha1::new_from_slice(&key).map_err(|_| OtpError::InvalidSecret)?;
    let counter_bytes = (counter as u64).to_be_bytes();
    mac.update(&counter_bytes);
    let hash = mac.finalize().into_bytes();

    let offset = (hash[19] & 0x0f) as usize;
    let binary = ((u32::from(hash[offset]) & 0x7f) << 24)
        | ((u32::from(hash[offset + 1]) & 0xff) << 16)
        | ((u32::from(hash[offset + 2]) & 0xff) << 8)
        | (u32::from(hash[offset + 3]) & 0xff);
    let modulo = 10u32.pow(digits as u32);
    Ok(format!("{:0width$}", binary % modulo, width = digits))
}

fn url_encode(input: &str) -> String {
    input
        .bytes()
        .flat_map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                vec![(byte as char).to_string()]
            }
            _ => vec![format!("%{:02X}", byte)],
        })
        .collect()
}
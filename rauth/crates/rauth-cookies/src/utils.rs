use std::collections::HashMap;
use rauth_crypto::hmac::{sign_cookie, unsign_cookie, HmacError};

pub fn parse_cookies(header: &str) -> HashMap<String, String> {
    header
        .split(';')
        .filter_map(|part| {
            let mut kv = part.splitn(2, '=');
            let key = kv.next()?.trim().to_string();
            let value = kv.next().unwrap_or("").trim().to_string();
            Some((key, value))
        })
        .collect()
}

pub fn sign_cookie_value(value: &str, secret: &str) -> Result<String, HmacError> {
    sign_cookie(value, secret)
}

pub fn unsign_cookie_value(signed: &str, secret: &str) -> Result<Option<String>, HmacError> {
    unsign_cookie(signed, secret)
}

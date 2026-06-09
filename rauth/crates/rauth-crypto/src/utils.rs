use rand::{RngCore, thread_rng};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};

/// Generate a cryptographically secure random string of given byte length, base64url encoded.
pub fn generate_random_string(byte_len: usize) -> String {
    let mut bytes = vec![0u8; byte_len];
    thread_rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(&bytes)
}

/// Generate a random token of given character length (hex).
pub fn generate_token(chars: usize) -> String {
    let bytes = (chars + 1) / 2;
    let mut buf = vec![0u8; bytes];
    thread_rng().fill_bytes(&mut buf);
    let mut s = hex::encode(&buf);
    s.truncate(chars);
    s
}

/// Generate a random ID (UUID v4 style as string).
pub fn generate_id() -> String {
    use rand::Rng;
    let mut rng = thread_rng();
    format!(
        "{:08x}-{:04x}-4{:03x}-{:04x}-{:012x}",
        rng.gen::<u32>(),
        rng.gen::<u16>(),
        rng.gen::<u16>() & 0x0fff,
        (rng.gen::<u16>() & 0x3fff) | 0x8000,
        rng.gen::<u64>() & 0xffffffffffff,
    )
}

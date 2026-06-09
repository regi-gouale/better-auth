use chacha20poly1305::{
    aead::{Aead, AeadCore, KeyInit, OsRng},
    XChaCha20Poly1305, XNonce,
};
use sha2::{Sha256, Digest};
use thiserror::Error;
use hex;

#[derive(Debug, Error)]
pub enum SymmetricError {
    #[error("Encryption failed")]
    EncryptionFailed,
    #[error("Decryption failed")]
    DecryptionFailed,
    #[error("Invalid ciphertext format")]
    InvalidFormat,
}

const NONCE_SIZE: usize = 24; // XChaCha20 nonce is 24 bytes

/// Encrypt `data` with XChaCha20-Poly1305 using `secret` (derived via SHA-256).
/// Returns hex-encoded: nonce (24 bytes) || ciphertext
pub fn symmetric_encrypt(secret: &str, data: &str) -> Result<String, SymmetricError> {
    let key = derive_key(secret);
    let cipher = XChaCha20Poly1305::new(&key.into());
    let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
    let ciphertext = cipher
        .encrypt(&nonce, data.as_bytes())
        .map_err(|_| SymmetricError::EncryptionFailed)?;
    let mut result = nonce.to_vec();
    result.extend_from_slice(&ciphertext);
    Ok(hex::encode(result))
}

/// Decrypt hex-encoded ciphertext (nonce || ciphertext) using `secret`.
pub fn symmetric_decrypt(secret: &str, data: &str) -> Result<String, SymmetricError> {
    let raw = hex::decode(data).map_err(|_| SymmetricError::InvalidFormat)?;
    if raw.len() <= NONCE_SIZE {
        return Err(SymmetricError::InvalidFormat);
    }
    let (nonce_bytes, ciphertext) = raw.split_at(NONCE_SIZE);
    let key = derive_key(secret);
    let cipher = XChaCha20Poly1305::new(&key.into());
    let nonce = XNonce::from_slice(nonce_bytes);
    let plaintext = cipher
        .decrypt(nonce, ciphertext)
        .map_err(|_| SymmetricError::DecryptionFailed)?;
    String::from_utf8(plaintext).map_err(|_| SymmetricError::DecryptionFailed)
}

fn derive_key(secret: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(secret.as_bytes());
    hasher.finalize().into()
}

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub const INVITE_PREFIX: &str = "MGIT-";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum InviteError {
    #[error("invite key must start with MGIT-")]
    InvalidPrefix,
    #[error("invite key encoding is invalid")]
    InvalidEncoding,
    #[error("invite key payload is incomplete")]
    Incomplete,
}

/// Decoded invite envelope carried in the pasteable string.
/// Contains NO Git PAT, NO Owner key, and NO persistent credential —
/// only the control-plane URL and a single-use random secret redeemed once over TLS.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InvitePayload {
    pub server_url: String,
    pub project_id: String,
    /// 128-bit+ CSPRNG secret encoded as hex (hashed with SHA-256 on server).
    pub nonce_hex: String,
}

pub fn generate_invite_secret_hex() -> String {
    let mut bytes = [0u8; 24]; // 192 bits of entropy
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

pub fn hash_invite_secret(nonce_hex: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"meigit-invite-v1:");
    hasher.update(nonce_hex.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn encode_invite_key(payload: &InvitePayload) -> String {
    let json = serde_json::to_vec(payload).unwrap_or_default();
    format!("{INVITE_PREFIX}{}", URL_SAFE_NO_PAD.encode(json))
}

pub fn decode_invite_key(raw: &str) -> Result<InvitePayload, InviteError> {
    let trimmed = raw.trim();
    let body = trimmed
        .strip_prefix(INVITE_PREFIX)
        .ok_or(InviteError::InvalidPrefix)?;
    let bytes = URL_SAFE_NO_PAD
        .decode(body)
        .map_err(|_| InviteError::InvalidEncoding)?;
    let payload: InvitePayload =
        serde_json::from_slice(&bytes).map_err(|_| InviteError::InvalidEncoding)?;
    if payload.server_url.is_empty()
        || payload.project_id.is_empty()
        || payload.nonce_hex.len() < 32
    {
        return Err(InviteError::Incomplete);
    }
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_invite_key_and_hashes_deterministically() {
        let secret = generate_invite_secret_hex();
        let payload = InvitePayload {
            server_url: "https://sync.example.com".into(),
            project_id: "proj-alpha".into(),
            nonce_hex: secret.clone(),
        };
        let encoded = encode_invite_key(&payload);
        assert!(encoded.starts_with(INVITE_PREFIX));
        let decoded = decode_invite_key(&encoded).expect("decode");
        assert_eq!(decoded, payload);
        assert_eq!(hash_invite_secret(&secret).len(), 64);
    }
}

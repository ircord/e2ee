//! Encrypted files (`docs/wire.md` section 6.4).
//!
//! A file attached to an encrypted message is encrypted before upload with
//! AES-256-GCM under a fresh key used for that file only. The uploaded blob
//! is the 12-byte nonce followed by the ciphertext and its 16-byte tag; there
//! is no associated data. The key and the SHA-256 of the blob travel inside
//! the encrypted message as the attachment's `key` and `sha256`, so the
//! server stores an opaque blob it can neither read nor replace.
//!
//! This is Web Crypto's `AES-GCM` with a 12-byte `iv` and the default 128-bit
//! tag, so a browser can implement it natively; `test-vectors/files.json`
//! holds the bytes any implementation must produce and the files it must
//! refuse.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::codec::{hex, random};
use crate::error::{Error, Result, malformed};

/// Bytes of a file key.
pub const FILE_KEY_LEN: usize = 32;
/// Bytes of the nonce at the start of an uploaded file.
pub const FILE_NONCE_LEN: usize = 12;
/// Bytes of the authentication tag at the end of an uploaded file.
pub const FILE_TAG_LEN: usize = 16;

/// A file encrypted for upload.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedFile {
    /// What to upload: nonce, ciphertext, tag.
    pub bytes: Vec<u8>,
    /// The attachment's `key`: the file key, base64url.
    pub key: String,
    /// The attachment's `sha256`: SHA-256 of `bytes`, lowercase hex.
    pub sha256: String,
}

impl core::fmt::Debug for SealedFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SealedFile")
            .field("len", &self.bytes.len())
            .field("sha256", &self.sha256)
            .finish_non_exhaustive()
    }
}

/// Encrypts a file for upload with a fresh random key and nonce.
pub fn seal_file(plain: &[u8]) -> Result<SealedFile> {
    let key = Zeroizing::new(random::<FILE_KEY_LEN>()?);
    let nonce = random::<FILE_NONCE_LEN>()?;
    seal_with(&key, &nonce, plain)
}

/// The deterministic part of [`seal_file`], for the test vectors.
pub(crate) fn seal_with(
    key: &[u8; FILE_KEY_LEN],
    nonce: &[u8; FILE_NONCE_LEN],
    plain: &[u8],
) -> Result<SealedFile> {
    // AES-GCM's limit is 2^36 - 32 bytes, the only way encryption fails.
    let sealed = Aes256Gcm::new(key.into())
        .encrypt(Nonce::from_slice(nonce), plain)
        .map_err(|_| Error::TooLarge {
            what: "file",
            len: plain.len(),
            max: usize::try_from((1u64 << 36) - 32).unwrap_or(usize::MAX),
        })?;
    let mut bytes = Vec::with_capacity(FILE_NONCE_LEN + sealed.len());
    bytes.extend_from_slice(nonce);
    bytes.extend_from_slice(&sealed);
    Ok(SealedFile {
        sha256: hex(&Sha256::digest(&bytes)),
        key: URL_SAFE_NO_PAD.encode(key),
        bytes,
    })
}

/// Checks a downloaded file against the attachment's `sha256` and decrypts
/// it with its `key`. Fails, with nothing decrypted, when the file is not
/// the one the message named or does not decrypt.
pub fn open_file(bytes: &[u8], key: &str, sha256: &str) -> Result<Vec<u8>> {
    if hex(&Sha256::digest(bytes)) != sha256 {
        return Err(malformed("file", "SHA-256 does not match the attachment"));
    }
    let key = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(key)
            .map_err(|_| malformed("file key", "not base64url"))?,
    );
    let key: &[u8; FILE_KEY_LEN] = key
        .as_slice()
        .try_into()
        .map_err(|_| malformed("file key", "not 32 bytes"))?;
    if bytes.len() < FILE_NONCE_LEN + FILE_TAG_LEN {
        return Err(malformed("file", "shorter than nonce and tag"));
    }
    let (nonce, sealed) = bytes.split_at(FILE_NONCE_LEN);
    Aes256Gcm::new(key.into())
        .decrypt(Nonce::from_slice(nonce), sealed)
        .map_err(|_| malformed("file", "does not decrypt with its key"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_round_trips() {
        let s = seal_file(b"a picture of a cat").unwrap();
        assert_eq!(s.bytes.len(), FILE_NONCE_LEN + 18 + FILE_TAG_LEN);
        assert_eq!(s.key.len(), 43);
        assert_eq!(
            open_file(&s.bytes, &s.key, &s.sha256).unwrap(),
            b"a picture of a cat"
        );
        let empty = seal_file(b"").unwrap();
        assert_eq!(
            open_file(&empty.bytes, &empty.key, &empty.sha256).unwrap(),
            b""
        );
    }

    #[test]
    fn keys_and_nonces_are_fresh() {
        let (a, b) = (seal_file(b"x").unwrap(), seal_file(b"x").unwrap());
        assert_ne!(a.key, b.key);
        assert_ne!(a.bytes[..FILE_NONCE_LEN], b.bytes[..FILE_NONCE_LEN]);
    }

    #[test]
    fn a_changed_file_or_wrong_key_is_refused() {
        let s = seal_file(b"a picture of a cat").unwrap();
        for i in [0, FILE_NONCE_LEN, s.bytes.len() - 1] {
            let mut bent = s.bytes.clone();
            bent[i] ^= 1;
            assert!(open_file(&bent, &s.key, &s.sha256).is_err());
            // A server that also fixes the hash still fails the tag.
            let rehashed = hex(&Sha256::digest(&bent));
            assert!(open_file(&bent, &s.key, &rehashed).is_err());
        }
        let other = seal_file(b"x").unwrap();
        assert!(open_file(&s.bytes, &other.key, &s.sha256).is_err());
        assert!(open_file(&s.bytes, &s.key, &s.sha256.to_uppercase()).is_err());
        assert!(open_file(&s.bytes, &s.key[..42], &s.sha256).is_err());
    }
}

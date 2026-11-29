//! Account identity keys, device keys, and device certificates.
//!
//! An account has one identity key. Each device has its own device key, which
//! is its MLS signature key. The identity key signs a certificate for each
//! device; peers accept a device only if its certificate verifies under the
//! identity key they have pinned for that account. The byte layouts are in
//! `docs/wire.md`.

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use openmls_traits::signatures::{Signer, SignerError};
use openmls_traits::types::SignatureScheme;
use zeroize::Zeroizing;

use crate::codec::{Reader, Writer, hex, random};
use crate::error::{Error, Result, malformed};

/// Format version of certificates and certificate requests.
pub const CERTIFICATE_VERSION: u8 = 1;

/// The most bytes an account name may have.
pub const MAX_ACCOUNT_LEN: usize = 64;

const CERTIFICATE_LABEL: &[u8] = b"ircord-e2ee/1 device certificate";
const REQUEST_LABEL: &[u8] = b"ircord-e2ee/1 certificate request";

/// A device's random 128-bit id, fixed for the life of the device.
#[derive(
    Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub struct DeviceId(pub [u8; 16]);

impl DeviceId {
    pub(crate) fn random() -> Result<Self> {
        Ok(Self(random()?))
    }

    /// Lowercase hex, as used in JSON and in logs.
    pub fn to_hex(&self) -> String {
        hex(&self.0)
    }

    pub fn from_hex(s: &str) -> Result<Self> {
        Ok(Self(crate::codec::unhex("device id", s)?))
    }
}

impl core::fmt::Debug for DeviceId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "DeviceId({})", self.to_hex())
    }
}

/// Checks an account name: 1 to 64 bytes of UTF-8 with no whitespace or
/// control characters. The client passes the name as the IRC network's
/// services know it, case-folded the way the `account` tag reports it.
pub fn validate_account(account: &str) -> Result<()> {
    if account.is_empty() || account.len() > MAX_ACCOUNT_LEN {
        return Err(malformed("account", "must be 1 to 64 bytes"));
    }
    if account.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(malformed(
            "account",
            "contains whitespace or a control character",
        ));
    }
    Ok(())
}

/// The secret half of an account identity key.
pub struct AccountIdentity {
    key: SigningKey,
}

impl AccountIdentity {
    pub fn generate() -> Result<Self> {
        let seed = Zeroizing::new(random::<32>()?);
        Ok(Self::from_seed(&seed))
    }

    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            key: SigningKey::from_bytes(seed),
        }
    }

    pub(crate) fn seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.key.to_bytes())
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    pub(crate) fn sign_labeled(&self, label: &[u8], body: &[u8]) -> [u8; 64] {
        sign(&self.key, label, body)
    }

    /// Signs a certificate for the device that made `request`, after checking
    /// that the request is for this account and that the device holds its key.
    pub fn certify(
        &self,
        account: &str,
        request: &CertificateRequest,
    ) -> Result<DeviceCertificate> {
        request.verify()?;
        if request.account != account {
            return Err(Error::InvalidCertificate("request is for another account"));
        }
        Ok(DeviceCertificate::sign(
            self,
            account,
            request.device_id,
            request.device_key,
        ))
    }
}

/// A device's secret signing key. It signs everything the device sends in
/// MLS, and certificate requests.
pub struct DeviceKey {
    key: SigningKey,
}

impl DeviceKey {
    pub fn generate() -> Result<Self> {
        let seed = Zeroizing::new(random::<32>()?);
        Ok(Self::from_seed(&seed))
    }

    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            key: SigningKey::from_bytes(seed),
        }
    }

    pub(crate) fn seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.key.to_bytes())
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    pub(crate) fn sign_labeled(&self, label: &[u8], body: &[u8]) -> [u8; 64] {
        sign(&self.key, label, body)
    }

    /// The device key as an X25519 private key (RFC 7748 clamps it), for
    /// receiving the identity key in a code approval (`docs/wire.md` 3.2.1).
    pub(crate) fn x25519_secret(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.key.to_scalar_bytes())
    }
}

/// An Ed25519 public key as the X25519 public key of the same secret.
pub(crate) fn x25519_public(ed25519: &[u8; 32]) -> Result<[u8; 32]> {
    VerifyingKey::from_bytes(ed25519)
        .map(|k| k.to_montgomery().to_bytes())
        .map_err(|_| Error::InvalidCertificate("not an Ed25519 public key"))
}

impl Signer for DeviceKey {
    fn sign(&self, payload: &[u8]) -> core::result::Result<Vec<u8>, SignerError> {
        Ok(self.key.sign(payload).to_bytes().to_vec())
    }

    fn signature_scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

pub(crate) fn verify(public: &[u8; 32], label: &[u8], body: &[u8], signature: &[u8; 64]) -> bool {
    let Ok(key) = VerifyingKey::from_bytes(public) else {
        return false;
    };
    let mut msg = Vec::with_capacity(label.len() + 1 + body.len());
    msg.extend_from_slice(label);
    msg.push(0);
    msg.extend_from_slice(body);
    key.verify_strict(&msg, &Signature::from_bytes(signature))
        .is_ok()
}

fn sign(key: &SigningKey, label: &[u8], body: &[u8]) -> [u8; 64] {
    let mut msg = Vec::with_capacity(label.len() + 1 + body.len());
    msg.extend_from_slice(label);
    msg.push(0);
    msg.extend_from_slice(body);
    key.sign(&msg).to_bytes()
}

/// A new device's request to be certified: its account, id and public key,
/// signed with the device key to prove the device holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificateRequest {
    pub account: String,
    pub device_id: DeviceId,
    pub device_key: [u8; 32],
    signature: [u8; 64],
}

impl CertificateRequest {
    pub(crate) fn new(account: &str, device_id: DeviceId, key: &DeviceKey) -> Result<Self> {
        validate_account(account)?;
        let device_key = key.public_key();
        let body = Self::body(account, device_id, &device_key);
        Ok(Self {
            account: account.to_owned(),
            device_id,
            device_key,
            signature: sign(&key.key, REQUEST_LABEL, &body),
        })
    }

    fn body(account: &str, device_id: DeviceId, device_key: &[u8; 32]) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(CERTIFICATE_VERSION)
            .opaque8(account.as_bytes())
            .fixed(&device_id.0)
            .fixed(device_key);
        w.finish()
    }

    pub fn verify(&self) -> Result<()> {
        let body = Self::body(&self.account, self.device_id, &self.device_key);
        if verify(&self.device_key, REQUEST_LABEL, &body, &self.signature) {
            Ok(())
        } else {
            Err(Error::InvalidCertificate(
                "request signature does not verify",
            ))
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Self::body(&self.account, self.device_id, &self.device_key);
        out.extend_from_slice(&self.signature);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new("certificate request", bytes);
        if r.u8()? != CERTIFICATE_VERSION {
            return Err(malformed("certificate request", "unknown version"));
        }
        let account = account_from(r.opaque8()?, "certificate request")?;
        let device_id = DeviceId(r.fixed()?);
        let device_key = r.fixed()?;
        let signature = r.fixed()?;
        r.finish()?;
        let request = Self {
            account,
            device_id,
            device_key,
            signature,
        };
        request.verify()?;
        Ok(request)
    }
}

pub(crate) fn account_from(bytes: &[u8], what: &'static str) -> Result<String> {
    let account =
        core::str::from_utf8(bytes).map_err(|_| malformed(what, "account is not UTF-8"))?;
    validate_account(account)?;
    Ok(account.to_owned())
}

/// A device certificate: the identity key's statement that `device_key` is a
/// device of `account`. It is carried as the MLS basic credential of the
/// device's leaf, so every member can check it from the group state alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceCertificate {
    pub account: String,
    pub identity_key: [u8; 32],
    pub device_id: DeviceId,
    pub device_key: [u8; 32],
    signature: [u8; 64],
}

impl DeviceCertificate {
    fn body(
        account: &str,
        identity_key: &[u8; 32],
        device_id: DeviceId,
        device_key: &[u8; 32],
    ) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(CERTIFICATE_VERSION)
            .opaque8(account.as_bytes())
            .fixed(identity_key)
            .fixed(&device_id.0)
            .fixed(device_key);
        w.finish()
    }

    pub(crate) fn sign(
        identity: &AccountIdentity,
        account: &str,
        device_id: DeviceId,
        device_key: [u8; 32],
    ) -> Self {
        let identity_key = identity.public_key();
        let body = Self::body(account, &identity_key, device_id, &device_key);
        Self {
            account: account.to_owned(),
            identity_key,
            device_id,
            device_key,
            signature: sign(&identity.key, CERTIFICATE_LABEL, &body),
        }
    }

    /// Checks the signature against the identity key the certificate names.
    /// Whether that identity key is the right one for the account is the
    /// trust store's decision, not this function's.
    pub fn verify_signature(&self) -> Result<()> {
        let body = Self::body(
            &self.account,
            &self.identity_key,
            self.device_id,
            &self.device_key,
        );
        if verify(
            &self.identity_key,
            CERTIFICATE_LABEL,
            &body,
            &self.signature,
        ) {
            Ok(())
        } else {
            Err(Error::InvalidCertificate("signature does not verify"))
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Self::body(
            &self.account,
            &self.identity_key,
            self.device_id,
            &self.device_key,
        );
        out.extend_from_slice(&self.signature);
        out
    }

    /// Parses a certificate and checks its signature.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new("device certificate", bytes);
        if r.u8()? != CERTIFICATE_VERSION {
            return Err(malformed("device certificate", "unknown version"));
        }
        let account = account_from(r.opaque8()?, "device certificate")?;
        let identity_key = r.fixed()?;
        let device_id = DeviceId(r.fixed()?);
        let device_key = r.fixed()?;
        let signature = r.fixed()?;
        r.finish()?;
        let cert = Self {
            account,
            identity_key,
            device_id,
            device_key,
            signature,
        };
        cert.verify_signature()?;
        Ok(cert)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(seed: u8) -> (DeviceId, DeviceKey) {
        (DeviceId([seed; 16]), DeviceKey::from_seed(&[seed; 32]))
    }

    #[test]
    fn certificate_round_trip() {
        let identity = AccountIdentity::from_seed(&[1; 32]);
        let (id, key) = device(2);
        let request = CertificateRequest::new("alice", id, &key).unwrap();
        let request = CertificateRequest::from_bytes(&request.to_bytes()).unwrap();
        let cert = identity.certify("alice", &request).unwrap();
        let parsed = DeviceCertificate::from_bytes(&cert.to_bytes()).unwrap();
        assert_eq!(parsed, cert);
        assert_eq!(parsed.device_key, key.public_key());
        assert_eq!(parsed.identity_key, identity.public_key());
    }

    #[test]
    fn tampered_certificate_is_rejected() {
        let identity = AccountIdentity::from_seed(&[1; 32]);
        let (id, key) = device(2);
        let request = CertificateRequest::new("alice", id, &key).unwrap();
        let cert = identity.certify("alice", &request).unwrap().to_bytes();
        for i in 0..cert.len() {
            let mut bad = cert.clone();
            bad[i] ^= 0x01;
            assert!(DeviceCertificate::from_bytes(&bad).is_err(), "byte {i}");
        }
        assert!(DeviceCertificate::from_bytes(&cert[..cert.len() - 1]).is_err());
    }

    #[test]
    fn certify_rejects_another_account_and_a_forged_request() {
        let identity = AccountIdentity::from_seed(&[1; 32]);
        let (id, key) = device(2);
        let request = CertificateRequest::new("mallory", id, &key).unwrap();
        assert!(identity.certify("alice", &request).is_err());
        let mut bytes = CertificateRequest::new("alice", id, &key)
            .unwrap()
            .to_bytes();
        let n = bytes.len();
        bytes[n - 1] ^= 1;
        assert!(CertificateRequest::from_bytes(&bytes).is_err());
    }

    #[test]
    fn account_names() {
        assert!(validate_account("alice").is_ok());
        assert!(validate_account("").is_err());
        assert!(validate_account("a b").is_err());
        assert!(validate_account("a\u{7}").is_err());
        assert!(validate_account(&"a".repeat(65)).is_err());
    }
}

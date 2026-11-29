//! Adding a device with a passkey (`docs/wire.md` section 12).
//!
//! A device that holds the account's identity key seals the key's seed
//! under a secret only one passkey can produce, the output of the WebAuthn
//! PRF extension for [`PRF_INPUT`], and the server stores the sealed copy
//! (a [`PasskeyWrap`]) as opaque bytes. A new device asks the passkey for
//! the same output, opens the copy and certifies itself. The account record
//! ([`AccountRecord`]) carries what a code approval hands over, sealed under
//! a key from the identity seed, so only devices holding the identity key
//! can read or write it.
//!
//! The desktop apps reach a passkey only through a page in the system
//! browser. The page seals the PRF output to a one-time key the app made
//! ([`HandoffKey`], [`seal_handoff`]), so nothing on the way can read it.
//! To turn a passkey on, the page also seals a secret the app got from the
//! server for that hand-off ([`seal_handoff_with_secret`]), and only such a
//! hand-off may seal a wrap ([`AuthenticatedUnlock`]).

use aes_gcm::aead::{Aead, KeyInit, Payload as AeadPayload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use openmls_rust_crypto::RustCrypto;
use openmls_traits::crypto::OpenMlsCrypto;
use openmls_traits::types::{HpkeAeadType, HpkeCiphertext, HpkeConfig, HpkeKdfType, HpkeKemType};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::codec::{Reader, Writer, hex, random};
use crate::error::{Error, Result, malformed};
use crate::identity::{AccountIdentity, DeviceKey, account_from, validate_account, x25519_public};

/// Format version of passkey wraps, account records and hand-offs.
pub const PASSKEY_VERSION: u8 = 1;

/// Format version of a hand-off that carries a hand-off secret
/// (`docs/wire.md` 12.5.1).
pub const AUTHENTICATED_HANDOFF_VERSION: u8 = 2;

/// Bytes of a hand-off secret.
pub const HANDOFF_SECRET_LEN: usize = 32;

/// The PRF extension's `first` input, as ASCII. The browser hashes it with
/// its own prefix before it reaches the authenticator.
pub const PRF_INPUT: &str = "ircord-e2ee/3 passkey unlock";

/// Bytes of a PRF output.
pub const PRF_LEN: usize = 32;

/// The most bytes a WebAuthn credential ID may have.
pub const MAX_CREDENTIAL_ID_LEN: usize = 1023;

/// The most bytes an account record's JSON may have.
pub const MAX_RECORD_LEN: usize = 65_536;

/// The highest account record counter: 2^53 - 1, so that JavaScript holds
/// every counter exactly.
pub const MAX_RECORD_COUNTER: u64 = (1 << 53) - 1;

const WRAP_INFO: &[u8] = b"ircord-e2ee/3 passkey wrap";
const RECORD_INFO: &[u8] = b"ircord-e2ee/3 account record";
const HANDOFF_INFO: &[u8] = b"ircord-e2ee/3 passkey handoff";
const IDENTITY_INFO: &[u8] = b"ircord-e2ee/3 identity handover";

const SALT_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const SEED_LEN: usize = 32;
const HANDOFF_KEY_LEN: usize = 32;

/// HPKE with the primitives of the MLS cipher suite: DHKEM(X25519,
/// HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305 (RFC 9180).
const HPKE: HpkeConfig = HpkeConfig(
    HpkeKemType::DhKem25519,
    HpkeKdfType::HkdfSha256,
    HpkeAeadType::ChaCha20Poly1305,
);

fn check_credential_id(credential_id: &[u8]) -> Result<()> {
    if credential_id.is_empty() || credential_id.len() > MAX_CREDENTIAL_ID_LEN {
        return Err(malformed("credential id", "must be 1 to 1023 bytes"));
    }
    Ok(())
}

fn prf_bytes(prf: &[u8]) -> Result<&[u8; PRF_LEN]> {
    prf.try_into()
        .map_err(|_| malformed("passkey output", "must be 32 bytes"))
}

/// HKDF-SHA256 to a 32-byte AES-256-GCM key.
fn derive_key(salt: &[u8], ikm: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(info, out.as_mut())
        .expect("32 bytes is a valid HKDF-SHA256 length");
    out
}

fn aes_seal(key: &[u8; 32], nonce: &[u8; NONCE_LEN], aad: &[u8], plain: &[u8]) -> Vec<u8> {
    Aes256Gcm::new(key.into())
        .encrypt(Nonce::from_slice(nonce), AeadPayload { msg: plain, aad })
        .expect("AES-GCM seals anything below 2^36 bytes")
}

fn aes_open(key: &[u8; 32], nonce: &[u8; NONCE_LEN], aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    Aes256Gcm::new(key.into())
        .decrypt(Nonce::from_slice(nonce), AeadPayload { msg: sealed, aad })
        .ok()
}

/// The identity key's seed, sealed under one passkey's PRF output.
#[derive(Clone, PartialEq, Eq)]
pub struct PasskeyWrap {
    pub account: String,
    /// The public key the sealed seed must match.
    pub identity_key: [u8; 32],
    /// The passkey's WebAuthn credential ID.
    pub credential_id: Vec<u8>,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
    sealed: [u8; SEED_LEN + TAG_LEN],
}

impl core::fmt::Debug for PasskeyWrap {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PasskeyWrap")
            .field("account", &self.account)
            .field("identity_key", &hex(&self.identity_key))
            .field("credential_id", &hex(&self.credential_id))
            .finish_non_exhaustive()
    }
}

impl PasskeyWrap {
    /// Every field before the nonce, as encoded: the associated data.
    fn header(
        account: &str,
        identity_key: &[u8; 32],
        credential_id: &[u8],
        salt: &[u8; SALT_LEN],
    ) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(PASSKEY_VERSION)
            .opaque8(account.as_bytes())
            .fixed(identity_key)
            .opaque16(credential_id)
            .fixed(salt);
        w.finish()
    }

    /// Seals `seed` with `identity_key` in the header. Callers make sure the
    /// two belong together; the vectors use this to build a wrap whose seed
    /// does not match its key.
    pub(crate) fn seal_raw(
        account: &str,
        identity_key: [u8; 32],
        seed: &[u8; SEED_LEN],
        credential_id: &[u8],
        prf: &[u8],
        salt: [u8; SALT_LEN],
        nonce: [u8; NONCE_LEN],
    ) -> Result<Self> {
        validate_account(account)?;
        check_credential_id(credential_id)?;
        let prf = prf_bytes(prf)?;
        let key = derive_key(&salt, prf, WRAP_INFO);
        let aad = Self::header(account, &identity_key, credential_id, &salt);
        let sealed = aes_seal(&key, &nonce, &aad, seed)
            .try_into()
            .expect("32 bytes and a 16-byte tag");
        Ok(Self {
            account: account.to_owned(),
            identity_key,
            credential_id: credential_id.to_vec(),
            salt,
            nonce,
            sealed,
        })
    }

    /// Seals the identity's seed with a fresh salt and nonce.
    pub(crate) fn seal(
        identity: &AccountIdentity,
        account: &str,
        credential_id: &[u8],
        prf: &[u8],
    ) -> Result<Self> {
        Self::seal_raw(
            account,
            identity.public_key(),
            &identity.seed(),
            credential_id,
            prf,
            random()?,
            random()?,
        )
    }

    /// Opens the wrap with a PRF output. Checks that the seed's public key
    /// is `identity_key`; whether that is the account's right key is the
    /// caller's check (`docs/wire.md` 12.3).
    pub(crate) fn open(&self, prf: &[u8]) -> Result<AccountIdentity> {
        let prf = prf_bytes(prf)?;
        let key = derive_key(&self.salt, prf, WRAP_INFO);
        let aad = Self::header(
            &self.account,
            &self.identity_key,
            &self.credential_id,
            &self.salt,
        );
        let seed = Zeroizing::new(
            aes_open(&key, &self.nonce, &aad, &self.sealed)
                .ok_or(Error::Passkey("the passkey's copy does not open with it"))?,
        );
        let seed: &[u8; SEED_LEN] = seed
            .as_slice()
            .try_into()
            .map_err(|_| malformed("passkey wrap", "seed is not 32 bytes"))?;
        let identity = AccountIdentity::from_seed(seed);
        if identity.public_key() != self.identity_key {
            return Err(Error::Passkey(
                "the passkey's copy holds another key than it names",
            ));
        }
        Ok(identity)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Self::header(
            &self.account,
            &self.identity_key,
            &self.credential_id,
            &self.salt,
        );
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.sealed);
        out
    }

    /// Parses a wrap. Nothing is decrypted or checked against a key here.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        const WHAT: &str = "passkey wrap";
        let mut r = Reader::new(WHAT, bytes);
        if r.u8()? != PASSKEY_VERSION {
            return Err(malformed(WHAT, "unknown version"));
        }
        let account = account_from(r.opaque8()?, WHAT)?;
        let identity_key = r.fixed()?;
        let credential_id = r.opaque16()?.to_vec();
        check_credential_id(&credential_id)?;
        let salt = r.fixed()?;
        let nonce = r.fixed()?;
        let sealed = r.fixed()?;
        r.finish()?;
        Ok(Self {
            account,
            identity_key,
            credential_id,
            salt,
            nonce,
            sealed,
        })
    }
}

/// What a code approval hands over, sealed under a key from the identity
/// seed: only devices holding the identity key read or write it.
#[derive(Clone, PartialEq, Eq)]
pub struct AccountRecord {
    pub account: String,
    pub identity_key: [u8; 32],
    /// Only goes up. A device refuses a record below the highest it has seen.
    pub counter: u64,
    nonce: [u8; NONCE_LEN],
    sealed: Vec<u8>,
}

impl core::fmt::Debug for AccountRecord {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AccountRecord")
            .field("account", &self.account)
            .field("identity_key", &hex(&self.identity_key))
            .field("counter", &self.counter)
            .field("len", &self.sealed.len())
            .finish_non_exhaustive()
    }
}

/// Checks a record's JSON: a JSON object of at most [`MAX_RECORD_LEN`]
/// bytes. Its fields are the clients' (`docs/wire.md` 12.4).
fn check_record_json(json: &[u8]) -> Result<()> {
    if json.len() > MAX_RECORD_LEN {
        return Err(Error::TooLarge {
            what: "account record",
            len: json.len(),
            max: MAX_RECORD_LEN,
        });
    }
    serde_json::from_slice::<serde_json::Map<String, serde_json::Value>>(json)
        .map_err(|e| malformed("account record", format!("not a JSON object: {e}")))?;
    Ok(())
}

impl AccountRecord {
    fn header(account: &str, identity_key: &[u8; 32], counter: u64) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(PASSKEY_VERSION)
            .opaque8(account.as_bytes())
            .fixed(identity_key)
            .u64(counter);
        w.finish()
    }

    /// Seals `json` without checking it, for the vectors' refused cases.
    pub(crate) fn seal_raw(
        identity: &AccountIdentity,
        account: &str,
        counter: u64,
        json: &[u8],
        nonce: [u8; NONCE_LEN],
    ) -> Result<Self> {
        validate_account(account)?;
        if counter > MAX_RECORD_COUNTER {
            return Err(malformed("account record", "counter above 2^53 - 1"));
        }
        let identity_key = identity.public_key();
        let key = derive_key(&[0; 32], identity.seed().as_ref(), RECORD_INFO);
        let aad = Self::header(account, &identity_key, counter);
        Ok(Self {
            account: account.to_owned(),
            identity_key,
            counter,
            nonce,
            sealed: aes_seal(&key, &nonce, &aad, json),
        })
    }

    pub(crate) fn seal_with(
        identity: &AccountIdentity,
        account: &str,
        counter: u64,
        json: &str,
        nonce: [u8; NONCE_LEN],
    ) -> Result<Self> {
        check_record_json(json.as_bytes())?;
        Self::seal_raw(identity, account, counter, json.as_bytes(), nonce)
    }

    /// Opens the record with the identity it names, and checks its JSON.
    pub(crate) fn open(&self, identity: &AccountIdentity) -> Result<String> {
        if identity.public_key() != self.identity_key {
            return Err(Error::Passkey(
                "the account record is of another identity key",
            ));
        }
        let key = derive_key(&[0; 32], identity.seed().as_ref(), RECORD_INFO);
        let aad = Self::header(&self.account, &self.identity_key, self.counter);
        let json = aes_open(&key, &self.nonce, &aad, &self.sealed)
            .ok_or_else(|| malformed("account record", "does not open"))?;
        check_record_json(&json)?;
        String::from_utf8(json).map_err(|_| malformed("account record", "not UTF-8"))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Self::header(&self.account, &self.identity_key, self.counter);
        out.extend_from_slice(&self.nonce);
        let mut w = Writer::new();
        w.opaque24(&self.sealed);
        out.extend_from_slice(&w.finish());
        out
    }

    /// Parses a record. Nothing is decrypted here.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        const WHAT: &str = "account record";
        let mut r = Reader::new(WHAT, bytes);
        if r.u8()? != PASSKEY_VERSION {
            return Err(malformed(WHAT, "unknown version"));
        }
        let account = account_from(r.opaque8()?, WHAT)?;
        let identity_key = r.fixed()?;
        let counter = r.u64()?;
        if counter > MAX_RECORD_COUNTER {
            return Err(malformed(WHAT, "counter above 2^53 - 1"));
        }
        let nonce = r.fixed()?;
        let sealed = r.opaque24()?.to_vec();
        r.finish()?;
        if sealed.len() < TAG_LEN || sealed.len() > MAX_RECORD_LEN + TAG_LEN {
            return Err(malformed(WHAT, "sealed JSON of the wrong length"));
        }
        Ok(Self {
            account,
            identity_key,
            counter,
            nonce,
            sealed,
        })
    }
}

/// Opens an account record of `account` with its identity, refusing one
/// below `highest`, the highest counter seen. Returns the counter and JSON.
pub(crate) fn open_record(
    identity: &AccountIdentity,
    account: &str,
    highest: u64,
    bytes: &[u8],
) -> Result<(u64, String)> {
    let record = AccountRecord::from_bytes(bytes)?;
    if record.account != account {
        return Err(Error::Passkey("the account record is of another account"));
    }
    if record.counter < highest {
        return Err(Error::Passkey("an older account record than one seen"));
    }
    let json = record.open(identity)?;
    Ok((record.counter, json))
}

/// What a passkey prompt produced: the credential ID and its PRF output.
///
/// The PRF output stays inside: this hand-off is not authenticated as to
/// its sender, so its output may only open a wrap the server stores
/// (`Device::create_from_handoff`, `Device::unlock_with_handoff`), never
/// seal a new one (`docs/wire.md` 12.5).
#[derive(Clone, PartialEq, Eq)]
pub struct PasskeyUnlock {
    pub credential_id: Vec<u8>,
    prf: Zeroizing<[u8; PRF_LEN]>,
}

impl PasskeyUnlock {
    pub(crate) fn prf(&self) -> &[u8; PRF_LEN] {
        &self.prf
    }
}

impl core::fmt::Debug for PasskeyUnlock {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PasskeyUnlock")
            .field("credential_id", &hex(&self.credential_id))
            .finish_non_exhaustive()
    }
}

/// What a passkey prompt produced, from a hand-off that carried the
/// hand-off secret the app expected, for the passkey it expected
/// (`HandoffKey::open_with_secret`).
///
/// It may seal a wrap (`Device::seal_passkey_wrap_from_handoff`). The PRF
/// output stays inside all the same: what the secret proves, and what it
/// does not, is in `docs/wire.md` 12.5.1.
pub struct AuthenticatedUnlock {
    pub credential_id: Vec<u8>,
    prf: Zeroizing<[u8; PRF_LEN]>,
}

impl AuthenticatedUnlock {
    pub(crate) fn prf(&self) -> &[u8; PRF_LEN] {
        &self.prf
    }
}

impl core::fmt::Debug for AuthenticatedUnlock {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AuthenticatedUnlock")
            .field("credential_id", &hex(&self.credential_id))
            .finish_non_exhaustive()
    }
}

/// A hand-off's content, opened: the credential ID, the PRF output, and
/// the hand-off secret when its version carries one.
struct HandoffContent {
    credential_id: Vec<u8>,
    prf: Zeroizing<[u8; PRF_LEN]>,
    secret: Option<Zeroizing<[u8; HANDOFF_SECRET_LEN]>>,
}

/// A desktop app's one-time key for a passkey hand-off: an X25519 key pair
/// for HPKE. It lives in memory for one sign-in or unlock and is never saved.
pub struct HandoffKey {
    private: Zeroizing<Vec<u8>>,
    public: [u8; HANDOFF_KEY_LEN],
}

impl HandoffKey {
    pub fn generate() -> Result<Self> {
        let seed = Zeroizing::new(random::<32>()?);
        Self::from_seed(&seed)
    }

    /// The key pair HPKE's `DeriveKeyPair` makes from `seed`.
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self> {
        let pair = RustCrypto::default()
            .derive_hpke_keypair(HPKE, seed)
            .map_err(|_| malformed("hand-off key", "cannot derive a key pair"))?;
        Ok(Self {
            private: Zeroizing::new(pair.private.to_vec()),
            public: pair
                .public
                .as_slice()
                .try_into()
                .map_err(|_| malformed("hand-off key", "not an X25519 key"))?,
        })
    }

    /// The public key, for the page address.
    pub fn public_key(&self) -> [u8; HANDOFF_KEY_LEN] {
        self.public
    }

    /// Opens what the page sealed to this key, of either version, for
    /// opening a wrap. Takes the key: an app opens at most one hand-off per
    /// key pair (`docs/wire.md` 12.5).
    pub fn open(self, sealed: &[u8]) -> Result<PasskeyUnlock> {
        let content = self.open_content(sealed)?;
        Ok(PasskeyUnlock {
            credential_id: content.credential_id,
            prf: content.prf,
        })
    }

    /// Opens a hand-off that must carry `secret`, the hand-off secret the
    /// app got from its server for this hand-off, and be of
    /// `credential_id`, the passkey the person chose to turn on, for
    /// sealing a wrap. A hand-off without a secret, with another one, or of
    /// another passkey is refused. Takes the key, as `open` does.
    pub fn open_with_secret(
        self,
        sealed: &[u8],
        secret: &[u8],
        credential_id: &[u8],
    ) -> Result<AuthenticatedUnlock> {
        use subtle::ConstantTimeEq as _;
        let expected: &[u8; HANDOFF_SECRET_LEN] = secret
            .try_into()
            .map_err(|_| malformed("hand-off secret", "must be 32 bytes"))?;
        let content = self.open_content(sealed)?;
        let Some(carried) = content.secret else {
            return Err(Error::Passkey("the hand-off carries no hand-off secret"));
        };
        if !bool::from(carried.ct_eq(expected)) {
            return Err(Error::Passkey(
                "the hand-off carries another hand-off secret",
            ));
        }
        if content.credential_id != credential_id {
            return Err(Error::Passkey(
                "the hand-off is of another passkey than the one turned on",
            ));
        }
        Ok(AuthenticatedUnlock {
            credential_id: content.credential_id,
            prf: content.prf,
        })
    }

    fn open_content(self, sealed: &[u8]) -> Result<HandoffContent> {
        const WHAT: &str = "passkey hand-off";
        let mut r = Reader::new(WHAT, sealed);
        let version = r.u8()?;
        if version != PASSKEY_VERSION && version != AUTHENTICATED_HANDOFF_VERSION {
            return Err(malformed(WHAT, "unknown version"));
        }
        let enc: [u8; HANDOFF_KEY_LEN] = r.fixed()?;
        let ciphertext = r.opaque16()?;
        r.finish()?;
        let input = HpkeCiphertext {
            kem_output: enc.to_vec().into(),
            ciphertext: ciphertext.to_vec().into(),
        };
        let plain = Zeroizing::new(
            RustCrypto::default()
                .hpke_open(
                    HPKE,
                    &input,
                    &self.private,
                    HANDOFF_INFO,
                    &handoff_aad(version, &self.public),
                )
                .map_err(|_| Error::Passkey("the hand-off does not open with this key"))?,
        );
        let mut r = Reader::new(WHAT, &plain);
        let prf = Zeroizing::new(r.fixed::<PRF_LEN>()?);
        let credential_id = r.opaque16()?.to_vec();
        let secret = if version == AUTHENTICATED_HANDOFF_VERSION {
            Some(Zeroizing::new(r.fixed::<HANDOFF_SECRET_LEN>()?))
        } else {
            None
        };
        r.finish()?;
        check_credential_id(&credential_id)?;
        Ok(HandoffContent {
            credential_id,
            prf,
            secret,
        })
    }
}

fn handoff_aad(version: u8, public_key: &[u8; HANDOFF_KEY_LEN]) -> Vec<u8> {
    let mut aad = vec![version];
    aad.extend_from_slice(public_key);
    aad
}

/// Seals a passkey's credential ID and PRF output to a desktop app's
/// one-time public key, for the callback address (`docs/wire.md` 12.5).
/// The app may only open a wrap with it.
pub fn seal_handoff(
    public_key: &[u8; HANDOFF_KEY_LEN],
    credential_id: &[u8],
    prf: &[u8],
) -> Result<Vec<u8>> {
    check_credential_id(credential_id)?;
    let prf = prf_bytes(prf)?;
    let mut w = Writer::new();
    w.fixed(prf).opaque16(credential_id);
    seal_handoff_raw(PASSKEY_VERSION, public_key, &Zeroizing::new(w.finish()))
}

/// Seals a passkey's credential ID and PRF output with the hand-off secret
/// the page fetched for this hand-off over the person's session, so that
/// the app may seal a wrap with it (`docs/wire.md` 12.5.1).
pub fn seal_handoff_with_secret(
    public_key: &[u8; HANDOFF_KEY_LEN],
    credential_id: &[u8],
    prf: &[u8],
    secret: &[u8],
) -> Result<Vec<u8>> {
    check_credential_id(credential_id)?;
    let prf = prf_bytes(prf)?;
    let secret: &[u8; HANDOFF_SECRET_LEN] = secret
        .try_into()
        .map_err(|_| malformed("hand-off secret", "must be 32 bytes"))?;
    let mut w = Writer::new();
    w.fixed(prf).opaque16(credential_id).fixed(secret);
    seal_handoff_raw(
        AUTHENTICATED_HANDOFF_VERSION,
        public_key,
        &Zeroizing::new(w.finish()),
    )
}

/// Seals hand-off content of `version` without checking it, for the
/// vectors' refused cases.
pub(crate) fn seal_handoff_raw(
    version: u8,
    public_key: &[u8; HANDOFF_KEY_LEN],
    plain: &[u8],
) -> Result<Vec<u8>> {
    let sealed = RustCrypto::default()
        .hpke_seal(
            HPKE,
            public_key,
            HANDOFF_INFO,
            &handoff_aad(version, public_key),
            plain,
        )
        .map_err(|_| malformed("hand-off key", "not an X25519 public key"))?;
    let enc = sealed.kem_output.as_slice();
    if enc.len() != HANDOFF_KEY_LEN {
        return Err(malformed("passkey hand-off", "unexpected KEM output"));
    }
    let mut w = Writer::new();
    w.u8(version)
        .fixed(enc)
        .opaque16(sealed.ciphertext.as_slice());
    Ok(w.finish())
}

fn identity_aad(identity_key: &[u8; 32], device_key: &[u8; 32]) -> Vec<u8> {
    let mut aad = vec![PASSKEY_VERSION];
    aad.extend_from_slice(identity_key);
    aad.extend_from_slice(device_key);
    aad
}

/// Seals the identity key's seed to a new device's device key, for the code
/// approval's handover (`docs/wire.md` 3.2.1): HPKE to the X25519 form of
/// the Ed25519 key that the certificate request names.
pub(crate) fn seal_identity(identity: &AccountIdentity, device_key: &[u8; 32]) -> Result<Vec<u8>> {
    seal_identity_raw(&identity.seed(), &identity.public_key(), device_key)
}

/// Seals `seed` with `identity_key` in the associated data. Callers make
/// sure the two belong together; the vectors use this for a handover whose
/// seed is not of the key it names.
pub(crate) fn seal_identity_raw(
    seed: &[u8; SEED_LEN],
    identity_key: &[u8; 32],
    device_key: &[u8; 32],
) -> Result<Vec<u8>> {
    let recipient = x25519_public(device_key)?;
    let sealed = RustCrypto::default()
        .hpke_seal(
            HPKE,
            &recipient,
            IDENTITY_INFO,
            &identity_aad(identity_key, device_key),
            seed,
        )
        .map_err(|_| malformed("device key", "not an X25519 public key"))?;
    let mut w = Writer::new();
    w.u8(PASSKEY_VERSION)
        .fixed(sealed.kem_output.as_slice())
        .fixed(sealed.ciphertext.as_slice());
    let out = w.finish();
    debug_assert_eq!(out.len(), 1 + 32 + SEED_LEN + TAG_LEN);
    Ok(out)
}

/// Opens an identity handover with this device's key, and checks that the
/// seed is that of `identity_key`.
pub(crate) fn open_identity(
    key: &DeviceKey,
    identity_key: &[u8; 32],
    sealed: &[u8],
) -> Result<AccountIdentity> {
    const WHAT: &str = "identity handover";
    let mut r = Reader::new(WHAT, sealed);
    if r.u8()? != PASSKEY_VERSION {
        return Err(malformed(WHAT, "unknown version"));
    }
    let enc: [u8; HANDOFF_KEY_LEN] = r.fixed()?;
    let ciphertext: [u8; SEED_LEN + TAG_LEN] = r.fixed()?;
    r.finish()?;
    let input = HpkeCiphertext {
        kem_output: enc.to_vec().into(),
        ciphertext: ciphertext.to_vec().into(),
    };
    let seed = Zeroizing::new(
        RustCrypto::default()
            .hpke_open(
                HPKE,
                &input,
                key.x25519_secret().as_ref(),
                IDENTITY_INFO,
                &identity_aad(identity_key, &key.public_key()),
            )
            .map_err(|_| Error::InvalidCertificate("the identity handover does not open"))?,
    );
    let seed: &[u8; SEED_LEN] = seed
        .as_slice()
        .try_into()
        .map_err(|_| malformed(WHAT, "seed is not 32 bytes"))?;
    let identity = AccountIdentity::from_seed(seed);
    if identity.public_key() != *identity_key {
        return Err(Error::InvalidCertificate(
            "the identity handover holds another key",
        ));
    }
    Ok(identity)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRF: [u8; 32] = [5; 32];

    #[test]
    fn a_wrap_round_trips_and_opens() {
        let identity = AccountIdentity::from_seed(&[1; 32]);
        let wrap = PasskeyWrap::seal(&identity, "alice", b"cred", &PRF).unwrap();
        let parsed = PasskeyWrap::from_bytes(&wrap.to_bytes()).unwrap();
        assert_eq!(parsed, wrap);
        assert_eq!(parsed.to_bytes().len(), 1 + 6 + 32 + 2 + 4 + 32 + 12 + 48);
        let opened = parsed.open(&PRF).unwrap();
        assert_eq!(opened.public_key(), identity.public_key());
        assert!(parsed.open(&[6; 32]).is_err());
        assert!(parsed.open(&PRF[..31]).is_err());
    }

    #[test]
    fn every_byte_of_a_wrap_matters() {
        let identity = AccountIdentity::from_seed(&[1; 32]);
        let bytes = PasskeyWrap::seal(&identity, "alice", b"cred", &PRF)
            .unwrap()
            .to_bytes();
        for i in 0..bytes.len() {
            let mut bad = bytes.clone();
            bad[i] ^= 1;
            let opened = PasskeyWrap::from_bytes(&bad).and_then(|w| w.open(&PRF));
            assert!(opened.is_err(), "byte {i}");
        }
        assert!(PasskeyWrap::from_bytes(&bytes[..bytes.len() - 1]).is_err());
        let mut long = bytes.clone();
        long.push(0);
        assert!(PasskeyWrap::from_bytes(&long).is_err());
    }

    #[test]
    fn parsers_refuse_credential_ids_out_of_bounds() {
        let identity = AccountIdentity::from_seed(&[1; 32]);
        let good = PasskeyWrap::seal(&identity, "alice", b"c", &PRF)
            .unwrap()
            .to_bytes();
        // version 0, account 1..7, key 7..39, credential 39..42, then the rest.
        for len in [0usize, 1024] {
            let mut bytes = good[..39].to_vec();
            bytes.extend_from_slice(&(len as u16).to_be_bytes());
            bytes.extend(core::iter::repeat_n(7, len));
            bytes.extend_from_slice(&good[42..]);
            assert!(PasskeyWrap::from_bytes(&bytes).is_err(), "{len} bytes");
        }
        for len in [0usize, 1024] {
            let mut plain = PRF.to_vec();
            plain.extend_from_slice(&(len as u16).to_be_bytes());
            plain.extend(core::iter::repeat_n(7, len));
            let key = HandoffKey::from_seed(&[9; 32]).unwrap();
            let sealed = seal_handoff_raw(PASSKEY_VERSION, &key.public_key(), &plain).unwrap();
            assert!(key.open(&sealed).is_err(), "{len} bytes");
        }
    }

    #[test]
    fn a_handover_of_another_seed_is_refused() {
        let identity = AccountIdentity::from_seed(&[1; 32]);
        let device = DeviceKey::from_seed(&[2; 32]);
        let sealed =
            seal_identity_raw(&[4; 32], &identity.public_key(), &device.public_key()).unwrap();
        assert!(open_identity(&device, &identity.public_key(), &sealed).is_err());
    }

    #[test]
    fn credential_ids_are_bounded() {
        let identity = AccountIdentity::from_seed(&[1; 32]);
        assert!(PasskeyWrap::seal(&identity, "alice", b"", &PRF).is_err());
        assert!(PasskeyWrap::seal(&identity, "alice", &[1; 1024], &PRF).is_err());
        assert!(PasskeyWrap::seal(&identity, "alice", &[1; 1023], &PRF).is_ok());
    }

    #[test]
    fn a_record_round_trips_and_needs_its_identity() {
        let identity = AccountIdentity::from_seed(&[1; 32]);
        let record =
            AccountRecord::seal_with(&identity, "alice", 3, r#"{"verified":[]}"#, [2; 12]).unwrap();
        let bytes = record.to_bytes();
        assert_eq!(AccountRecord::from_bytes(&bytes).unwrap(), record);
        let (counter, json) = open_record(&identity, "alice", 3, &bytes).unwrap();
        assert_eq!((counter, json.as_str()), (3, r#"{"verified":[]}"#));
        assert!(open_record(&identity, "alice", 4, &bytes).is_err());
        assert!(open_record(&identity, "bob", 0, &bytes).is_err());
        let other = AccountIdentity::from_seed(&[2; 32]);
        assert!(open_record(&other, "alice", 0, &bytes).is_err());
        for i in 0..bytes.len() {
            let mut bad = bytes.clone();
            bad[i] ^= 1;
            assert!(
                open_record(&identity, "alice", 0, &bad).is_err(),
                "byte {i}"
            );
        }
    }

    #[test]
    fn a_record_is_a_json_object_of_bounded_size() {
        let identity = AccountIdentity::from_seed(&[1; 32]);
        for bad in ["[]", "1", "", "{", "{\"a\":1} x"] {
            assert!(AccountRecord::seal_with(&identity, "alice", 1, bad, [0; 12]).is_err());
        }
        let big = format!("{{\"a\":\"{}\"}}", "x".repeat(MAX_RECORD_LEN));
        assert!(AccountRecord::seal_with(&identity, "alice", 1, &big, [0; 12]).is_err());
        let fits = format!("{{\"a\":\"{}\"}}", "x".repeat(MAX_RECORD_LEN - 8));
        let record = AccountRecord::seal_with(&identity, "alice", 1, &fits, [0; 12]).unwrap();
        let (_, json) = open_record(&identity, "alice", 0, &record.to_bytes()).unwrap();
        assert_eq!(json, fits);
    }

    #[test]
    fn an_identity_handover_opens_only_on_its_device() {
        let identity = AccountIdentity::from_seed(&[1; 32]);
        let device = DeviceKey::from_seed(&[2; 32]);
        let sealed = seal_identity(&identity, &device.public_key()).unwrap();
        assert_eq!(sealed.len(), 81);
        let opened = open_identity(&device, &identity.public_key(), &sealed).unwrap();
        assert_eq!(opened.public_key(), identity.public_key());
        let other = DeviceKey::from_seed(&[3; 32]);
        assert!(open_identity(&other, &identity.public_key(), &sealed).is_err());
        let wrong = AccountIdentity::from_seed(&[4; 32]).public_key();
        assert!(open_identity(&device, &wrong, &sealed).is_err());
        for i in 0..sealed.len() {
            let mut bad = sealed.clone();
            bad[i] ^= 1;
            assert!(
                open_identity(&device, &identity.public_key(), &bad).is_err(),
                "byte {i}"
            );
        }
    }

    #[test]
    fn record_counters_stay_below_2_to_the_53() {
        let identity = AccountIdentity::from_seed(&[1; 32]);
        let top = AccountRecord::seal_with(&identity, "alice", MAX_RECORD_COUNTER, "{}", [0; 12]);
        assert!(AccountRecord::from_bytes(&top.unwrap().to_bytes()).is_ok());
        assert!(
            AccountRecord::seal_with(&identity, "alice", MAX_RECORD_COUNTER + 1, "{}", [0; 12])
                .is_err()
        );
        let mut bytes = AccountRecord::seal_with(&identity, "alice", 1, "{}", [0; 12])
            .unwrap()
            .to_bytes();
        bytes[39] = 0x00;
        bytes[40] = 0x20; // 2^53
        bytes[46] = 0x00;
        assert!(AccountRecord::from_bytes(&bytes).is_err());
    }

    #[test]
    fn a_handoff_opens_only_with_its_key() {
        let key = HandoffKey::from_seed(&[9; 32]).unwrap();
        let sealed = seal_handoff(&key.public_key(), b"cred", &PRF).unwrap();
        let opened = key.open(&sealed).unwrap();
        assert_eq!(opened.credential_id, b"cred");
        assert_eq!(*opened.prf(), PRF);
        let other = HandoffKey::generate().unwrap();
        assert!(other.open(&sealed).is_err());
        for i in 0..sealed.len() {
            let mut bad = sealed.clone();
            bad[i] ^= 1;
            let key = HandoffKey::from_seed(&[9; 32]).unwrap();
            assert!(key.open(&bad).is_err(), "byte {i}");
        }
        assert_eq!(
            HandoffKey::from_seed(&[3; 32]).unwrap().public_key(),
            HandoffKey::from_seed(&[3; 32]).unwrap().public_key()
        );
    }

    #[test]
    fn a_handoff_with_a_secret_opens_only_with_that_secret() {
        const SECRET: [u8; 32] = [8; 32];
        let fresh = || HandoffKey::from_seed(&[9; 32]).unwrap();
        let public = fresh().public_key();
        let sealed = seal_handoff_with_secret(&public, b"cred", &PRF, &SECRET).unwrap();
        assert_eq!(sealed[0], AUTHENTICATED_HANDOFF_VERSION);
        let opened = fresh().open_with_secret(&sealed, &SECRET, b"cred").unwrap();
        assert_eq!(opened.credential_id, b"cred");
        assert_eq!(*opened.prf(), PRF);
        // It can open a wrap like any hand-off.
        assert_eq!(*fresh().open(&sealed).unwrap().prf(), PRF);
        // Another secret, a secret of the wrong length, or none.
        let mut other = SECRET;
        other[31] ^= 1;
        assert!(fresh().open_with_secret(&sealed, &other, b"cred").is_err());
        assert!(
            fresh()
                .open_with_secret(&sealed, &SECRET[..31], b"cred")
                .is_err()
        );
        let plain = seal_handoff(&public, b"cred", &PRF).unwrap();
        assert!(fresh().open_with_secret(&plain, &SECRET, b"cred").is_err());
        // Another passkey than the one turned on.
        assert!(fresh().open_with_secret(&sealed, &SECRET, b"crex").is_err());
        // The version is in the associated data: content of the right shape
        // for the other version, sealed under one and relabelled as the
        // other, does not open.
        let content = |tail: &[u8]| {
            let mut c = PRF.to_vec();
            c.extend_from_slice(&4u16.to_be_bytes());
            c.extend_from_slice(b"cred");
            c.extend_from_slice(tail);
            c
        };
        let mut relabelled = seal_handoff_raw(PASSKEY_VERSION, &public, &content(&SECRET)).unwrap();
        relabelled[0] = AUTHENTICATED_HANDOFF_VERSION;
        assert!(
            fresh()
                .open_with_secret(&relabelled, &SECRET, b"cred")
                .is_err()
        );
        let mut downgraded =
            seal_handoff_raw(AUTHENTICATED_HANDOFF_VERSION, &public, &content(&[])).unwrap();
        downgraded[0] = PASSKEY_VERSION;
        assert!(fresh().open(&downgraded).is_err());
        // Version 2 content must end in the secret, and nothing after it.
        let short =
            seal_handoff_raw(AUTHENTICATED_HANDOFF_VERSION, &public, &content(&[])).unwrap();
        assert!(fresh().open(&short).is_err());
        let long = seal_handoff_raw(
            AUTHENTICATED_HANDOFF_VERSION,
            &public,
            &content(&[&SECRET[..], &[0]].concat()),
        )
        .unwrap();
        assert!(fresh().open_with_secret(&long, &SECRET, b"cred").is_err());
        assert!(seal_handoff_with_secret(&public, b"cred", &PRF, &SECRET[..31]).is_err());
        for i in 0..sealed.len() {
            let mut bad = sealed.clone();
            bad[i] ^= 1;
            assert!(
                fresh().open_with_secret(&bad, &SECRET, b"cred").is_err(),
                "byte {i}"
            );
        }
    }
}

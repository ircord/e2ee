//! A device: its keys, its trust store, and its MLS groups.
//!
//! Every operation that changes state either succeeds and saves the new state
//! through [`Storage`], or fails and leaves the device exactly as it was
//! before the call.

use std::collections::{BTreeMap, BTreeSet};

use openmls::messages::group_info::GroupInfo;
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as TlsSerialize};
use openmls::prelude::*;
use serde::{Deserialize, Serialize};

use crate::envelope::{DEFAULT_TAG_BUDGET, Envelope, MAX_TAG_VALUE_LEN};
use crate::error::{Error, Result, malformed, mls};
use crate::identity::{
    AccountIdentity, CertificateRequest, DeviceCertificate, DeviceId, DeviceKey, validate_account,
};
use crate::payload::{Assembly, MAX_PAYLOAD_LEN, PartBuffer, PartKey, Payload};
use crate::provider::Provider;
use crate::security_code::SecurityCode;
use crate::storage::Storage;
use crate::trust::{Trust, TrustStore};
use crate::{CIPHERSUITE, MAX_PAST_EPOCHS, PADDING};

/// Version of the state blob's layout.
const STATE_FORMAT: u32 = 1;

/// Bytes a group id has. Ids are random and fixed for the life of a group.
pub const GROUP_ID_LEN: usize = 16;

/// Bytes of MLS framing around a payload, with room to spare: measured at
/// 126 bytes for a 16-byte group id and the 3-byte authenticated data.
const MLS_OVERHEAD: usize = 256;

/// A group's id.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct GroupIdBytes(pub Vec<u8>);

impl core::fmt::Debug for GroupIdBytes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "GroupId({})", crate::codec::hex(&self.0))
    }
}

/// One device in a group, as its certificate names it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct DeviceRef {
    pub account: String,
    pub device_id: DeviceId,
}

impl From<&DeviceCertificate> for DeviceRef {
    fn from(cert: &DeviceCertificate) -> Self {
        Self {
            account: cert.account.clone(),
            device_id: cert.device_id,
        }
    }
}

/// What this device remembers about a group besides its MLS state.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct GroupMeta {
    /// The other account in this direct message.
    peer: String,
}

#[derive(Serialize, Deserialize)]
struct State {
    format: u32,
    account: String,
    device_id: DeviceId,
    device_seed: [u8; 32],
    identity_seed: Option<[u8; 32]>,
    certificate: Option<Vec<u8>>,
    trust: TrustStore,
    groups: BTreeMap<Vec<u8>, GroupMeta>,
    parts: PartBuffer,
    mls: Vec<(Vec<u8>, Vec<u8>)>,
}

impl Drop for State {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.device_seed.zeroize();
        if let Some(seed) = self.identity_seed.as_mut() {
            seed.zeroize();
        }
    }
}

/// A new direct message group, ready to be posted to the group log.
#[derive(Clone, Debug)]
pub struct DmStarted {
    pub group_id: GroupIdBytes,
    pub peer: String,
    /// The commit that added every device. Recorded in the group log.
    pub commit: Vec<u8>,
    /// The Welcome for every added device.
    pub welcome: Vec<u8>,
    /// The group info after the commit, for the group log.
    pub group_info: Option<Vec<u8>>,
}

/// A group this device joined from a Welcome.
#[derive(Clone, Debug)]
pub struct Joined {
    pub group_id: GroupIdBytes,
    pub peer: String,
    pub members: Vec<DeviceRef>,
}

/// A commit this device made. It is pending until the group log accepts it
/// (`confirm_commit`) or rejects it (`discard_commit`).
#[derive(Clone, Debug)]
pub struct Commit {
    pub group_id: GroupIdBytes,
    /// The epoch the commit applies to: what the group log compares.
    pub epoch: u64,
    pub commit: Vec<u8>,
    pub welcome: Option<Vec<u8>>,
    pub group_info: Option<Vec<u8>>,
}

/// A commit from another member, applied.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitApplied {
    pub group_id: GroupIdBytes,
    pub epoch: u64,
    pub committer: DeviceRef,
    pub added: Vec<DeviceRef>,
    pub removed: Vec<DeviceRef>,
    /// This device was removed and can no longer use the group.
    pub removed_self: bool,
}

/// The outcome of receiving one `+ircord/e2ee` tag.
// One value per received line, matched on at once: boxing the payload
// would only make the match noisier.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Received {
    /// A whole message.
    Message {
        group_id: GroupIdBytes,
        sender: DeviceRef,
        payload: Payload,
    },
    /// A part of a split message; the rest has not arrived yet.
    Partial {
        group_id: GroupIdBytes,
        have: u16,
        of: u16,
    },
    /// A message whose sender data names this device: normally its own
    /// message echoed back, which MLS cannot decrypt again (the client stored
    /// the plaintext when it sent it). Any member can produce this result,
    /// so it is not authenticated: the client must not change any state
    /// because of it, such as marking a message delivered.
    Own { group_id: GroupIdBytes },
}

/// A device and everything it knows.
pub struct Device<S: Storage> {
    storage: S,
    state: State,
    provider: Provider,
    key: DeviceKey,
    identity: Option<AccountIdentity>,
    certificate: Option<DeviceCertificate>,
    saved: Vec<u8>,
    tag_budget: usize,
}

/// What every leaf supports: this suite, basic credentials, and the
/// last-resort key package extension.
fn capabilities() -> Capabilities {
    Capabilities::new(
        None,
        Some(&[CIPHERSUITE]),
        Some(&[ExtensionType::LastResort]),
        None,
        Some(&[CredentialType::Basic]),
    )
}

fn group_config() -> MlsGroupCreateConfig {
    MlsGroupCreateConfig::builder()
        .ciphersuite(CIPHERSUITE)
        .capabilities(capabilities())
        .use_ratchet_tree_extension(true)
        .padding_size(PADDING)
        .max_past_epochs(MAX_PAST_EPOCHS)
        .wire_format_policy(MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .build()
}

fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .padding_size(PADDING)
        .max_past_epochs(MAX_PAST_EPOCHS)
        .wire_format_policy(MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .build()
}

fn ser(what: &'static str, m: &impl TlsSerialize) -> Result<Vec<u8>> {
    m.tls_serialize_detached()
        .map_err(|e| malformed(what, e.to_string()))
}

fn parse_message(what: &'static str, bytes: &[u8]) -> Result<MlsMessageIn> {
    MlsMessageIn::tls_deserialize_exact(bytes).map_err(|e| malformed(what, e.to_string()))
}

/// Reads and verifies the device certificate in an MLS credential.
fn certificate_in(credential: &Credential) -> Result<DeviceCertificate> {
    let basic = BasicCredential::try_from(credential.clone())
        .map_err(|_| Error::InvalidCertificate("not a basic credential"))?;
    DeviceCertificate::from_bytes(basic.identity())
}

/// Reads the device certificate out of an MLS credential and checks that it
/// belongs to the leaf's signature key.
fn certificate_of(credential: &Credential, signature_key: &[u8]) -> Result<DeviceCertificate> {
    let cert = certificate_in(credential)?;
    if cert.device_key.as_slice() != signature_key {
        return Err(Error::InvalidCertificate(
            "certificate is for another device key",
        ));
    }
    Ok(cert)
}

impl<S: Storage> Device<S> {
    /// Sets up the first device of an account: a new identity key, a new
    /// device key, and a certificate for the device.
    pub fn create_account(storage: S, account: &str) -> Result<Self> {
        validate_account(account)?;
        let identity = AccountIdentity::generate()?;
        let key = DeviceKey::generate()?;
        let device_id = DeviceId::random()?;
        let cert = DeviceCertificate::sign(&identity, account, device_id, key.public_key());
        let mut trust = TrustStore::default();
        trust.pin_new(account, identity.public_key());
        let state = State {
            format: STATE_FORMAT,
            account: account.to_owned(),
            device_id,
            device_seed: *key.seed(),
            identity_seed: Some(*identity.seed()),
            certificate: Some(cert.to_bytes()),
            trust,
            groups: BTreeMap::new(),
            parts: PartBuffer::default(),
            mls: Vec::new(),
        };
        Self::start(storage, state)
    }

    /// Sets up a further device of an account. It has a device key but no
    /// certificate until a device holding the identity key certifies it
    /// (`certificate_request`, then `install_certificate`).
    pub fn create_device(storage: S, account: &str) -> Result<Self> {
        validate_account(account)?;
        let key = DeviceKey::generate()?;
        let state = State {
            format: STATE_FORMAT,
            account: account.to_owned(),
            device_id: DeviceId::random()?,
            device_seed: *key.seed(),
            identity_seed: None,
            certificate: None,
            trust: TrustStore::default(),
            groups: BTreeMap::new(),
            parts: PartBuffer::default(),
            mls: Vec::new(),
        };
        Self::start(storage, state)
    }

    /// Opens a device from the state its storage holds.
    pub fn open(storage: S) -> Result<Self> {
        let bytes = storage
            .load()
            .map_err(Error::Storage)?
            .ok_or(Error::State("no device state is stored"))?;
        let state = Self::decode(&bytes)?;
        let mut device = Self::assemble(storage, state)?;
        device.saved = bytes;
        Ok(device)
    }

    fn start(storage: S, state: State) -> Result<Self> {
        let mut device = Self::assemble(storage, state)?;
        device.persist()?;
        Ok(device)
    }

    fn decode(bytes: &[u8]) -> Result<State> {
        let state: State =
            postcard::from_bytes(bytes).map_err(|e| malformed("device state", e.to_string()))?;
        if state.format != STATE_FORMAT {
            return Err(malformed("device state", "unknown format"));
        }
        Ok(state)
    }

    fn assemble(storage: S, mut state: State) -> Result<Self> {
        let key = DeviceKey::from_seed(&state.device_seed);
        let identity = state.identity_seed.as_ref().map(AccountIdentity::from_seed);
        let certificate = state
            .certificate
            .as_deref()
            .map(DeviceCertificate::from_bytes)
            .transpose()?;
        let provider = Provider::from_entries(core::mem::take(&mut state.mls));
        Ok(Self {
            storage,
            state,
            provider,
            key,
            identity,
            certificate,
            saved: Vec::new(),
            tag_budget: DEFAULT_TAG_BUDGET,
        })
    }

    fn encode(&mut self) -> Result<Vec<u8>> {
        self.state.mls = self.provider.entries();
        let out = postcard::to_allocvec(&self.state);
        self.state.mls = Vec::new();
        out.map_err(|e| malformed("device state", e.to_string()))
    }

    fn persist(&mut self) -> Result<()> {
        let bytes = self.encode()?;
        self.storage.save(&bytes).map_err(Error::Storage)?;
        self.saved = bytes;
        Ok(())
    }

    fn rollback(&mut self) {
        // The saved blob decoded when it was written, so this cannot fail.
        if let Ok(mut state) = Self::decode(&self.saved) {
            self.provider = Provider::from_entries(core::mem::take(&mut state.mls));
            self.state = state;
            self.identity = self
                .state
                .identity_seed
                .as_ref()
                .map(AccountIdentity::from_seed);
            self.certificate = self
                .state
                .certificate
                .as_deref()
                .and_then(|c| DeviceCertificate::from_bytes(c).ok());
        }
    }

    /// Runs one operation as a transaction: saved on success, undone on error.
    fn transact<T>(&mut self, op: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        match op(self) {
            Ok(v) => match self.persist() {
                Ok(()) => Ok(v),
                Err(e) => {
                    self.rollback();
                    Err(e)
                }
            },
            Err(e) => {
                self.rollback();
                Err(e)
            }
        }
    }

    /// The state blob as last saved.
    pub fn export_state(&self) -> &[u8] {
        &self.saved
    }

    pub fn account(&self) -> &str {
        &self.state.account
    }

    pub fn device_id(&self) -> DeviceId {
        self.state.device_id
    }

    pub fn device_key(&self) -> [u8; 32] {
        self.key.public_key()
    }

    /// This account's identity key, once the device has a certificate.
    pub fn identity_key(&self) -> Option<[u8; 32]> {
        self.certificate.as_ref().map(|c| c.identity_key)
    }

    /// Whether this device holds the identity key's secret half and so can
    /// certify further devices.
    pub fn holds_identity(&self) -> bool {
        self.identity.is_some()
    }

    pub fn certificate(&self) -> Option<&DeviceCertificate> {
        self.certificate.as_ref()
    }

    /// Characters of tag value each line may use. Defaults to
    /// [`DEFAULT_TAG_BUDGET`]; at most [`MAX_TAG_VALUE_LEN`], the most a
    /// receiver accepts.
    pub fn set_tag_budget(&mut self, chars: usize) -> Result<()> {
        if chars > MAX_TAG_VALUE_LEN {
            return Err(Error::TooLarge {
                what: "tag budget",
                len: chars,
                max: MAX_TAG_VALUE_LEN,
            });
        }
        self.tag_budget = chars;
        Ok(())
    }

    // ----- devices of this account -----

    /// The request this device sends to an approved device of its account.
    pub fn certificate_request(&self) -> Result<CertificateRequest> {
        CertificateRequest::new(&self.state.account, self.state.device_id, &self.key)
    }

    /// Certifies another device of this account. Needs the identity key.
    pub fn certify_device(&self, request: &[u8]) -> Result<DeviceCertificate> {
        let identity = self
            .identity
            .as_ref()
            .ok_or(Error::State("this device does not hold the identity key"))?;
        let request = CertificateRequest::from_bytes(request)?;
        identity.certify(&self.state.account, &request)
    }

    /// Installs the certificate an approved device made for this one.
    pub fn install_certificate(&mut self, cert: &[u8]) -> Result<()> {
        let cert = DeviceCertificate::from_bytes(cert)?;
        if cert.account != self.state.account
            || cert.device_id != self.state.device_id
            || cert.device_key != self.key.public_key()
        {
            return Err(Error::InvalidCertificate(
                "certificate is for another device",
            ));
        }
        if self.certificate.is_some() {
            return Err(Error::State("this device already has a certificate"));
        }
        self.transact(|d| {
            d.state.trust.check(&cert.account, &cert.identity_key)?;
            d.state.trust.pin_new(&cert.account, cert.identity_key);
            d.state.certificate = Some(cert.to_bytes());
            d.certificate = Some(cert);
            Ok(())
        })
    }

    fn own_certificate(&self) -> Result<&DeviceCertificate> {
        self.certificate
            .as_ref()
            .ok_or(Error::State("this device has no certificate yet"))
    }

    fn credential(&self) -> Result<CredentialWithKey> {
        let cert = self.own_certificate()?;
        Ok(CredentialWithKey {
            credential: BasicCredential::new(cert.to_bytes()).into(),
            signature_key: self.key.public_key().to_vec().into(),
        })
    }

    /// Single-use key packages for the key directory.
    pub fn key_packages(&mut self, count: usize) -> Result<Vec<Vec<u8>>> {
        self.transact(|d| {
            let credential = d.credential()?;
            (0..count)
                .map(|_| {
                    let bundle = KeyPackage::builder()
                        .leaf_node_capabilities(capabilities())
                        .build(CIPHERSUITE, &d.provider, &d.key, credential.clone())
                        .map_err(mls)?;
                    ser("key package", bundle.key_package())
                })
                .collect()
        })
    }

    /// The reusable key package that others use when the single-use ones run out.
    pub fn last_resort_key_package(&mut self) -> Result<Vec<u8>> {
        self.transact(|d| {
            let credential = d.credential()?;
            let bundle = KeyPackage::builder()
                .leaf_node_capabilities(capabilities())
                .mark_as_last_resort()
                .build(CIPHERSUITE, &d.provider, &d.key, credential)
                .map_err(mls)?;
            ser("key package", bundle.key_package())
        })
    }

    // ----- trust -----

    pub fn trust(&self) -> &TrustStore {
        &self.state.trust
    }

    /// Pins an identity key read from the key directory, on first use. Fails
    /// with [`Error::IdentityChanged`] if another key is pinned.
    pub fn pin_identity(&mut self, account: &str, identity_key: [u8; 32]) -> Result<Trust> {
        validate_account(account)?;
        self.transact(|d| {
            let trust = d.state.trust.check(account, &identity_key)?;
            d.state.trust.pin_new(account, identity_key);
            Ok(trust)
        })
    }

    /// Replaces a pinned identity key after the person acknowledged that the
    /// account started fresh. The verified mark is removed, and the direct
    /// messages with that account are forgotten: their devices belong to the
    /// old identity, and a new group replaces each of them. Returns the ids
    /// of the groups it forgot.
    pub fn accept_identity_change(
        &mut self,
        account: &str,
        identity_key: [u8; 32],
    ) -> Result<Vec<GroupIdBytes>> {
        validate_account(account)?;
        if account == self.state.account {
            return Err(Error::State("a device cannot re-pin its own account"));
        }
        self.transact(|d| {
            d.state.trust.replace(account, identity_key);
            let stale: Vec<GroupIdBytes> = d
                .state
                .groups
                .iter()
                .filter(|(_, m)| m.peer == account)
                .map(|(id, _)| GroupIdBytes(id.clone()))
                .collect();
            for id in &stale {
                let mut group = d.load_group(id)?;
                group.delete(d.provider.storage()).map_err(mls)?;
                d.state.groups.remove(&id.0);
            }
            Ok(stale)
        })
    }

    /// Records that the person compared security codes with `account`.
    pub fn set_verified(&mut self, account: &str, verified: bool) -> Result<()> {
        self.transact(|d| d.state.trust.set_verified(account, verified))
    }

    /// The security code for this account and `peer`, from the pinned keys.
    pub fn security_code(&self, peer: &str) -> Result<SecurityCode> {
        let own = self.own_certificate()?;
        let pin = self
            .state
            .trust
            .get(peer)
            .ok_or(Error::State("no identity is pinned for that account"))?;
        SecurityCode::derive((&own.account, &own.identity_key), (peer, &pin.identity_key))
    }

    // ----- validation -----

    /// Checks a message sender's identity key against the current pin. A
    /// device admitted under an identity that has since been replaced is
    /// refused.
    fn check_sender_identity(&self, cert: &DeviceCertificate) -> Result<()> {
        if cert.account == self.state.account {
            let own = self.own_certificate()?;
            if cert.identity_key != own.identity_key {
                return Err(Error::IdentityChanged {
                    account: cert.account.clone(),
                    pinned: own.identity_key,
                    presented: cert.identity_key,
                });
            }
            return Ok(());
        }
        match self.state.trust.check(&cert.account, &cert.identity_key)? {
            Trust::Pinned { .. } => Ok(()),
            Trust::FirstSeen => Err(Error::State("the sender's identity is not pinned")),
        }
    }

    /// Checks a member's leaf: a valid certificate for its key, from an
    /// identity that is pinned or seen for the first time. First-seen keys
    /// go into `new_pins`; the caller pins them only if the whole operation
    /// succeeds.
    fn check_leaf(
        &self,
        credential: &Credential,
        signature_key: &[u8],
        new_pins: &mut BTreeMap<String, [u8; 32]>,
    ) -> Result<DeviceCertificate> {
        let cert = certificate_of(credential, signature_key)?;
        if cert.account == self.state.account {
            let own = self.own_certificate()?;
            if cert.identity_key != own.identity_key {
                return Err(Error::IdentityChanged {
                    account: cert.account.clone(),
                    pinned: own.identity_key,
                    presented: cert.identity_key,
                });
            }
            return Ok(cert);
        }
        match new_pins.get(&cert.account) {
            Some(key) if *key != cert.identity_key => {
                return Err(Error::Membership(format!(
                    "two identity keys for {}",
                    cert.account
                )));
            }
            Some(_) => return Ok(cert),
            None => {}
        }
        if self.state.trust.check(&cert.account, &cert.identity_key)? == Trust::FirstSeen {
            new_pins.insert(cert.account.clone(), cert.identity_key);
        }
        Ok(cert)
    }

    /// Parses and checks key packages for a direct message with `peer`.
    fn check_key_packages(
        &self,
        peer: &str,
        key_packages: &[Vec<u8>],
        new_pins: &mut BTreeMap<String, [u8; 32]>,
    ) -> Result<(Vec<KeyPackage>, Vec<DeviceRef>)> {
        let mut out = Vec::new();
        let mut refs = Vec::new();
        let mut seen = BTreeSet::new();
        for bytes in key_packages {
            let kp = KeyPackageIn::tls_deserialize_exact(bytes.as_slice())
                .map_err(|e| malformed("key package", e.to_string()))?
                .validate(self.provider.crypto(), ProtocolVersion::Mls10)
                .map_err(mls)?;
            if kp.ciphersuite() != CIPHERSUITE {
                return Err(malformed("key package", "unsupported cipher suite"));
            }
            let leaf = kp.leaf_node();
            let cert =
                self.check_leaf(leaf.credential(), leaf.signature_key().as_slice(), new_pins)?;
            if cert.account != peer && cert.account != self.state.account {
                return Err(Error::Membership(format!(
                    "{} is not part of this conversation",
                    cert.account
                )));
            }
            if cert.account == self.state.account && cert.device_id == self.state.device_id {
                return Err(Error::Membership("a key package of this device".into()));
            }
            if !seen.insert((cert.account.clone(), cert.device_id)) {
                return Err(Error::Membership("two key packages for one device".into()));
            }
            refs.push(DeviceRef::from(&cert));
            out.push(kp);
        }
        Ok((out, refs))
    }

    fn meta(&self, group_id: &GroupIdBytes) -> Result<&GroupMeta> {
        self.state
            .groups
            .get(&group_id.0)
            .ok_or(Error::UnknownGroup)
    }

    fn load_group(&self, group_id: &GroupIdBytes) -> Result<MlsGroup> {
        self.meta(group_id)?;
        MlsGroup::load(self.provider.storage(), &GroupId::from_slice(&group_id.0))
            .map_err(mls)?
            .ok_or(Error::UnknownGroup)
    }

    fn member_certificates(
        &self,
        group: &MlsGroup,
    ) -> Result<Vec<(LeafNodeIndex, DeviceCertificate)>> {
        group
            .members()
            .map(|m| Ok((m.index, certificate_of(&m.credential, &m.signature_key)?)))
            .collect()
    }

    // ----- direct messages -----

    /// Starts a direct message with `peer`. `key_packages` holds one key
    /// package for each device to add: the peer's devices, and this
    /// account's other devices. The device merges the commit at once; if the
    /// group log rejects the new group, call `forget_group`.
    pub fn start_dm(&mut self, peer: &str, key_packages: &[Vec<u8>]) -> Result<DmStarted> {
        validate_account(peer)?;
        if peer == self.state.account {
            return Err(Error::Membership(
                "a direct message needs another account".into(),
            ));
        }
        self.transact(|d| {
            let mut new_pins = BTreeMap::new();
            let (kps, refs) = d.check_key_packages(peer, key_packages, &mut new_pins)?;
            if !refs.iter().any(|r| r.account == peer) {
                return Err(Error::Membership(format!("no device of {peer} to add")));
            }
            let group_id = crate::codec::random::<GROUP_ID_LEN>()?.to_vec();
            let credential = d.credential()?;
            let mut group = MlsGroup::new_with_group_id(
                &d.provider,
                &d.key,
                &group_config(),
                GroupId::from_slice(&group_id),
                credential,
            )
            .map_err(mls)?;
            let (commit, welcome, group_info) =
                group.add_members(&d.provider, &d.key, &kps).map_err(mls)?;
            group.merge_pending_commit(&d.provider).map_err(mls)?;
            for (account, key) in new_pins {
                d.state.trust.pin_new(&account, key);
            }
            d.state.groups.insert(
                group_id.clone(),
                GroupMeta {
                    peer: peer.to_owned(),
                },
            );
            Ok(DmStarted {
                group_id: GroupIdBytes(group_id),
                peer: peer.to_owned(),
                commit: ser("commit", &commit)?,
                welcome: ser("welcome", &welcome)?,
                group_info: group_info
                    .map(|gi| ser("group info", &MlsMessageOut::from(gi)))
                    .transpose()?,
            })
        })
    }

    /// Joins a direct message from a Welcome, after checking every member.
    pub fn join_dm(&mut self, welcome: &[u8]) -> Result<Joined> {
        self.own_certificate()?;
        self.transact(|d| {
            let MlsMessageBodyIn::Welcome(welcome) = parse_message("welcome", welcome)?.extract()
            else {
                return Err(malformed("welcome", "not a Welcome"));
            };
            let staged =
                StagedWelcome::new_from_welcome(&d.provider, &join_config(), welcome, None)
                    .map_err(mls)?;
            let group_id = staged.group_context().group_id().as_slice().to_vec();
            if group_id.len() != GROUP_ID_LEN {
                return Err(malformed("welcome", "group id has the wrong length"));
            }
            if d.state.groups.contains_key(&group_id) {
                return Err(Error::State("already a member of this group"));
            }
            if staged.group_context().ciphersuite() != CIPHERSUITE {
                return Err(malformed("welcome", "unsupported cipher suite"));
            }
            let mut new_pins = BTreeMap::new();
            let mut members = Vec::new();
            let mut others = BTreeSet::new();
            for m in staged.members() {
                let cert = d.check_leaf(&m.credential, &m.signature_key, &mut new_pins)?;
                if cert.account != d.state.account {
                    others.insert(cert.account.clone());
                }
                members.push(DeviceRef::from(&cert));
            }
            if members.iter().collect::<BTreeSet<_>>().len() != members.len() {
                return Err(Error::Membership("one device appears twice".into()));
            }
            let mut others = others.into_iter();
            let (Some(peer), None) = (others.next(), others.next()) else {
                return Err(Error::Membership(
                    "a direct message has exactly one other account".into(),
                ));
            };
            staged.into_group(&d.provider).map_err(mls)?;
            for (account, key) in new_pins {
                d.state.trust.pin_new(&account, key);
            }
            d.state
                .groups
                .insert(group_id.clone(), GroupMeta { peer: peer.clone() });
            members.sort();
            Ok(Joined {
                group_id: GroupIdBytes(group_id),
                peer,
                members,
            })
        })
    }

    /// The groups this device is in, with the other account of each.
    pub fn groups(&self) -> Vec<(GroupIdBytes, String)> {
        self.state
            .groups
            .iter()
            .map(|(id, m)| (GroupIdBytes(id.clone()), m.peer.clone()))
            .collect()
    }

    /// The devices in a group.
    pub fn members(&self, group_id: &GroupIdBytes) -> Result<Vec<DeviceRef>> {
        let group = self.load_group(group_id)?;
        let mut out: Vec<_> = self
            .member_certificates(&group)?
            .iter()
            .map(|(_, c)| DeviceRef::from(c))
            .collect();
        out.sort();
        Ok(out)
    }

    pub fn epoch(&self, group_id: &GroupIdBytes) -> Result<u64> {
        Ok(self.load_group(group_id)?.epoch().as_u64())
    }

    /// Whether this device is still a member of the group.
    pub fn is_active(&self, group_id: &GroupIdBytes) -> Result<bool> {
        Ok(self.load_group(group_id)?.is_active())
    }

    /// Deletes a group from this device.
    pub fn forget_group(&mut self, group_id: &GroupIdBytes) -> Result<()> {
        self.transact(|d| {
            let mut group = d.load_group(group_id)?;
            group.delete(d.provider.storage()).map_err(mls)?;
            d.state.groups.remove(&group_id.0);
            Ok(())
        })
    }

    // ----- messages -----

    /// Largest payload, in bytes, that fits one line under the tag budget.
    fn max_payload_len(&self) -> usize {
        let mls_bytes = self.tag_budget.saturating_sub(4) * 3 / 4;
        (mls_bytes.saturating_sub(MLS_OVERHEAD) / PADDING * PADDING)
            .saturating_sub(PADDING)
            .min(MAX_PAYLOAD_LEN)
    }

    /// Encrypts a payload into one or more `+ircord/e2ee` tag values, one
    /// per line, in order.
    pub fn encrypt(&mut self, group_id: &GroupIdBytes, payload: &Payload) -> Result<Vec<String>> {
        let max = self.max_payload_len();
        if max == 0 {
            return Err(Error::State("the tag budget is too small"));
        }
        let parts = payload.split(max)?;
        let budget = self.tag_budget;
        self.transact(|d| {
            let mut group = d.load_group(group_id)?;
            let class = payload.body.class();
            let mut out = Vec::with_capacity(parts.len());
            for part in &parts {
                group.set_aad(class.aad());
                let message = group
                    .create_message(&d.provider, &d.key, &part.to_bytes())
                    .map_err(mls)?;
                let tag = Envelope {
                    class,
                    mls_message: ser("message", &message)?,
                }
                .encode();
                if tag.len() > budget {
                    return Err(Error::TooLarge {
                        what: "encrypted part",
                        len: tag.len(),
                        max: budget,
                    });
                }
                out.push(tag);
            }
            Ok(out)
        })
    }

    /// Decrypts one received `+ircord/e2ee` tag value. `irc_account` is the
    /// IRC `account` tag of the line, which must name the same account as the
    /// sender's certificate.
    pub fn receive(&mut self, tag_value: &str, irc_account: &str) -> Result<Received> {
        let envelope = Envelope::parse(tag_value)?;
        let message = parse_message("message", &envelope.mls_message)?;
        if message.wire_format() != WireFormat::PrivateMessage {
            return Err(malformed("message", "not a PrivateMessage"));
        }
        let protocol = message.try_into_protocol_message().map_err(mls)?;
        if protocol.is_handshake_message() {
            return Err(malformed(
                "message",
                "group changes go through the group log",
            ));
        }
        let group_id = GroupIdBytes(protocol.group_id().as_slice().to_vec());
        self.transact(|d| {
            let mut group = d.load_group(&group_id)?;
            let processed = group.process_message(&d.provider, protocol).map_err(mls)?;
            if processed.aad() != envelope.class.aad().as_slice() {
                return Err(malformed(
                    "message",
                    "class does not match the authenticated data",
                ));
            }
            if !matches!(processed.sender(), Sender::Member(_)) {
                return Err(malformed("message", "sender is not a member"));
            }
            // The credential OpenMLS verified the message against: the
            // sender's leaf in the message's own epoch. The leaf at that index
            // now may belong to another device.
            let credential = processed.credential().clone();
            let bytes = match processed.into_content() {
                ProcessedMessageContent::ApplicationMessage(app) => app.into_bytes(),
                ProcessedMessageContent::OwnPrivateMessage => {
                    return Ok(Received::Own {
                        group_id: group_id.clone(),
                    });
                }
                _ => return Err(malformed("message", "not an application message")),
            };
            let cert = certificate_in(&credential)?;
            d.check_sender_identity(&cert)?;
            if cert.account != irc_account {
                return Err(Error::SenderMismatch {
                    credential: cert.account,
                    irc_account: irc_account.to_owned(),
                });
            }
            let payload = Payload::from_bytes(&bytes)?;
            if payload.body.class() != envelope.class {
                return Err(malformed("message", "class does not match the payload"));
            }
            let key = PartKey {
                group: group_id.0.clone(),
                account: cert.account.clone(),
                device: cert.device_id.0,
                id: payload.id,
            };
            Ok(match d.state.parts.offer(key, payload)? {
                Assembly::Complete(payload) => Received::Message {
                    group_id: group_id.clone(),
                    sender: DeviceRef::from(&cert),
                    payload,
                },
                Assembly::Waiting { have, of } => Received::Partial {
                    group_id: group_id.clone(),
                    have,
                    of,
                },
            })
        })
    }

    // ----- group changes -----

    fn commit_out(
        group_id: &GroupIdBytes,
        epoch: u64,
        commit: &MlsMessageOut,
        welcome: Option<MlsMessageOut>,
        group_info: Option<GroupInfo>,
    ) -> Result<Commit> {
        Ok(Commit {
            group_id: group_id.clone(),
            epoch,
            commit: ser("commit", commit)?,
            welcome: welcome.map(|w| ser("welcome", &w)).transpose()?,
            group_info: group_info
                .map(|gi| ser("group info", &MlsMessageOut::from(gi)))
                .transpose()?,
        })
    }

    /// Adds devices to a group: the peer's new devices or this account's.
    pub fn add_devices(
        &mut self,
        group_id: &GroupIdBytes,
        key_packages: &[Vec<u8>],
    ) -> Result<Commit> {
        self.transact(|d| {
            let peer = d.meta(group_id)?.peer.clone();
            let mut new_pins = BTreeMap::new();
            let (kps, refs) = d.check_key_packages(&peer, key_packages, &mut new_pins)?;
            if !new_pins.is_empty() {
                return Err(Error::Membership(
                    "a new account cannot join a direct message".into(),
                ));
            }
            let mut group = d.load_group(group_id)?;
            let present: BTreeSet<_> = d
                .member_certificates(&group)?
                .into_iter()
                .map(|(_, c)| DeviceRef::from(&c))
                .collect();
            if refs.iter().any(|r| present.contains(r)) {
                return Err(Error::Membership(
                    "that device is already in the group".into(),
                ));
            }
            let epoch = group.epoch().as_u64();
            let (commit, welcome, group_info) =
                group.add_members(&d.provider, &d.key, &kps).map_err(mls)?;
            Self::commit_out(group_id, epoch, &commit, Some(welcome), group_info)
        })
    }

    /// Removes devices from a group, for example one that was signed out.
    pub fn remove_devices(
        &mut self,
        group_id: &GroupIdBytes,
        devices: &[DeviceRef],
    ) -> Result<Commit> {
        self.transact(|d| {
            let mut group = d.load_group(group_id)?;
            let members = d.member_certificates(&group)?;
            let mut leaves = Vec::new();
            for target in devices {
                if target.account == d.state.account && target.device_id == d.state.device_id {
                    return Err(Error::State("a device cannot remove itself"));
                }
                let (index, _) = members
                    .iter()
                    .find(|(_, c)| DeviceRef::from(c) == *target)
                    .ok_or(Error::Membership("that device is not in the group".into()))?;
                leaves.push(*index);
            }
            let epoch = group.epoch().as_u64();
            let (commit, welcome, group_info) = group
                .remove_members(&d.provider, &d.key, &leaves)
                .map_err(mls)?;
            Self::commit_out(group_id, epoch, &commit, welcome, group_info)
        })
    }

    /// Commits a fresh key for this device. Done about once a week and after
    /// any removal, for post-compromise security.
    pub fn self_update(&mut self, group_id: &GroupIdBytes) -> Result<Commit> {
        self.transact(|d| {
            let mut group = d.load_group(group_id)?;
            let epoch = group.epoch().as_u64();
            let bundle = group
                .self_update(&d.provider, &d.key, LeafNodeParameters::default())
                .map_err(mls)?;
            let (commit, welcome, group_info) = bundle.into_contents();
            let welcome = welcome.map(|w| MlsMessageOut::from_welcome(w, ProtocolVersion::Mls10));
            Self::commit_out(group_id, epoch, &commit, welcome, group_info)
        })
    }

    /// The group log accepted this device's pending commit: apply it.
    pub fn confirm_commit(&mut self, group_id: &GroupIdBytes) -> Result<()> {
        self.transact(|d| {
            let mut group = d.load_group(group_id)?;
            if group.pending_commit().is_none() {
                return Err(Error::State("no pending commit"));
            }
            group.merge_pending_commit(&d.provider).map_err(mls)
        })
    }

    /// The group log rejected this device's pending commit (another commit
    /// won the epoch): drop it, process the winner, and try again.
    pub fn discard_commit(&mut self, group_id: &GroupIdBytes) -> Result<()> {
        self.transact(|d| {
            let mut group = d.load_group(group_id)?;
            group
                .clear_pending_commit(d.provider.storage())
                .map_err(mls)
        })
    }

    /// Applies a commit from the group log that another device made.
    pub fn process_commit(&mut self, commit: &[u8]) -> Result<CommitApplied> {
        let message = parse_message("commit", commit)?;
        let protocol = message.try_into_protocol_message().map_err(mls)?;
        let group_id = GroupIdBytes(protocol.group_id().as_slice().to_vec());
        self.transact(|d| {
            let mut group = d.load_group(&group_id)?;
            if group.pending_commit().is_some() {
                return Err(Error::State(
                    "this device has a pending commit: confirm or discard it first",
                ));
            }
            let peer = d.meta(&group_id)?.peer.clone();
            let processed = group.process_message(&d.provider, protocol).map_err(mls)?;
            let Sender::Member(committer_index) = *processed.sender() else {
                return Err(Error::Membership(
                    "only members commit to a direct message".into(),
                ));
            };
            let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content()
            else {
                return Err(malformed("commit", "not a commit"));
            };
            let members: BTreeMap<_, _> = d.member_certificates(&group)?.into_iter().collect();
            let committer = members
                .get(&committer_index)
                .ok_or_else(|| malformed("commit", "unknown committer"))?
                .clone();

            let mut new_pins = BTreeMap::new();
            let mut added = Vec::new();
            let mut removed = Vec::new();
            for queued in staged.queued_proposals() {
                match queued.proposal() {
                    Proposal::Add(add) => {
                        let leaf = add.key_package().leaf_node();
                        let cert = d.check_leaf(
                            leaf.credential(),
                            leaf.signature_key().as_slice(),
                            &mut new_pins,
                        )?;
                        if cert.account != peer && cert.account != d.state.account {
                            return Err(Error::Membership(format!(
                                "{} is not part of this conversation",
                                cert.account
                            )));
                        }
                        added.push(DeviceRef::from(&cert));
                    }
                    Proposal::Remove(remove) => {
                        let cert = members
                            .get(&remove.removed())
                            .ok_or_else(|| malformed("commit", "removes an empty leaf"))?;
                        removed.push(DeviceRef::from(cert));
                    }
                    Proposal::Update(update) => {
                        let Sender::Member(index) = *queued.sender() else {
                            return Err(malformed("commit", "update from a non-member"));
                        };
                        let old = members
                            .get(&index)
                            .ok_or_else(|| malformed("commit", "update from an empty leaf"))?;
                        let leaf = update.leaf_node();
                        let cert = d.check_leaf(
                            leaf.credential(),
                            leaf.signature_key().as_slice(),
                            &mut new_pins,
                        )?;
                        if DeviceRef::from(&cert) != DeviceRef::from(old) {
                            return Err(Error::Membership(
                                "an update changed a device's identity".into(),
                            ));
                        }
                    }
                    _ => {
                        return Err(malformed(
                            "commit",
                            "a proposal type this core does not use",
                        ));
                    }
                }
            }
            if let Some(leaf) = staged.update_path_leaf_node() {
                let cert = d.check_leaf(
                    leaf.credential(),
                    leaf.signature_key().as_slice(),
                    &mut new_pins,
                )?;
                if DeviceRef::from(&cert) != DeviceRef::from(&committer) {
                    return Err(Error::Membership(
                        "a commit changed the committer's identity".into(),
                    ));
                }
            }
            if !new_pins.is_empty() {
                return Err(Error::Membership(
                    "a new account cannot join a direct message".into(),
                ));
            }
            let mut after: BTreeSet<DeviceRef> = members
                .values()
                .map(DeviceRef::from)
                .filter(|r| !removed.contains(r))
                .collect();
            for r in &added {
                if !after.insert(r.clone()) {
                    return Err(Error::Membership("a commit adds a device twice".into()));
                }
            }
            let me = DeviceRef {
                account: d.state.account.clone(),
                device_id: d.state.device_id,
            };
            let removed_self = removed.contains(&me);
            group
                .merge_staged_commit(&d.provider, *staged)
                .map_err(mls)?;
            added.sort();
            removed.sort();
            Ok(CommitApplied {
                group_id: group_id.clone(),
                epoch: group.epoch().as_u64(),
                committer: DeviceRef::from(&committer),
                added,
                removed,
                removed_self,
            })
        })
    }
}

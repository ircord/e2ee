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
use crate::group::{DeviceList, GROUP_SETTINGS_EXTENSION, GroupSettings};
use crate::identity::{
    AccountIdentity, CertificateRequest, DeviceCertificate, DeviceId, DeviceKey, validate_account,
};
use crate::payload::{Assembly, MAX_PAYLOAD_LEN, PartBuffer, PartKey, Payload};
use crate::provider::Provider;
use crate::security_code::SecurityCode;
use crate::storage::Storage;
use crate::trust::{Trust, TrustStore, TrustStoreV1};
use crate::{CIPHERSUITE, GROUP_PAST_EPOCHS, MAX_PAST_EPOCHS, PADDING};

mod groups;
mod passkey;

pub use groups::{Accepted, GroupCreated, GroupJoined, Resolution};
pub use passkey::RecordOpened;

/// Version of the state blob's layout. Formats 1 (phase 1) and 2 (groups)
/// still open.
const STATE_FORMAT: u32 = 3;

/// Bytes a group id has. Ids are random and fixed for the life of a group.
pub const GROUP_ID_LEN: usize = 16;

/// Bytes of MLS framing around a payload, with room to spare: measured at
/// 126 bytes for a 16-byte group id and the 3-byte authenticated data.
const MLS_OVERHEAD: usize = 256;

/// A group's id.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct GroupIdBytes(pub Vec<u8>);

impl GroupIdBytes {
    /// The id as text: 32 lowercase hex digits, the only form used in JSON,
    /// API paths and queries (`docs/wire.md` section 7.6).
    pub fn to_hex(&self) -> String {
        crate::codec::hex(&self.0)
    }

    /// Parses the text form, rejecting any other (uppercase, base64url, a
    /// length other than 16 bytes).
    pub fn from_hex(s: &str) -> Result<Self> {
        Ok(Self(
            crate::codec::unhex::<GROUP_ID_LEN>("group id", s)?.to_vec(),
        ))
    }
}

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

/// Whether a group is a direct message or a group of several accounts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum GroupKind {
    /// A direct message with this other account.
    Dm { peer: String },
    /// A group with settings (title, admins) in its group context.
    Group,
}

/// What this device remembers about a group besides its MLS state.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct GroupMeta {
    kind: GroupKind,
    /// The bytes of this device's pending commit, by which it recognises its
    /// own commit among the candidates for an epoch.
    pending: Option<Vec<u8>>,
    /// The key package of this device's outstanding rejoin request. Only a
    /// Welcome made for it replaces this device's state of the group, and
    /// the request is dropped once the device follows a commit again.
    rejoin: Option<Vec<u8>>,
}

impl GroupMeta {
    fn new(kind: GroupKind) -> Self {
        Self {
            kind,
            pending: None,
            rejoin: None,
        }
    }

    fn peer(&self) -> Option<&str> {
        match &self.kind {
            GroupKind::Dm { peer } => Some(peer),
            GroupKind::Group => None,
        }
    }
}

/// One of this device's conversations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Conversation {
    Dm {
        group_id: GroupIdBytes,
        peer: String,
    },
    Group {
        group_id: GroupIdBytes,
        settings: GroupSettings,
    },
}

/// An identity key in a group that differs from this device's pin. The
/// group change that brought it was applied (`docs/wire.md` 7.4.4); the
/// client shows that the person started fresh, and calls
/// `Device::accept_identity_change` once the person acknowledges it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct IdentityChange {
    pub account: String,
    pub pinned: [u8; 32],
    pub presented: [u8; 32],
}

/// A signed device list, checked (`Device::check_device_list`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceListChecked {
    pub account: String,
    pub counter: u64,
    pub devices: Vec<DeviceId>,
    /// Devices of the account that are in one of this device's groups but
    /// not on the list: to be removed (`docs/wire.md` 7.4.5).
    pub stale: Vec<(GroupIdBytes, DeviceRef)>,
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
    /// The highest account record counter this device has opened
    /// (`docs/wire.md` 12.4).
    record_counter: u64,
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

/// A group as state format 1 remembered it: always a direct message.
#[derive(Deserialize)]
struct GroupMetaV1 {
    peer: String,
}

/// State format 1, as phase 1 cores wrote it.
#[derive(Deserialize)]
struct StateV1 {
    format: u32,
    account: String,
    device_id: DeviceId,
    device_seed: [u8; 32],
    identity_seed: Option<[u8; 32]>,
    certificate: Option<Vec<u8>>,
    trust: TrustStoreV1,
    groups: BTreeMap<Vec<u8>, GroupMetaV1>,
    parts: PartBuffer,
    mls: Vec<(Vec<u8>, Vec<u8>)>,
}

impl Drop for StateV1 {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.device_seed.zeroize();
        if let Some(seed) = self.identity_seed.as_mut() {
            seed.zeroize();
        }
    }
}

impl StateV1 {
    fn upgrade(mut self) -> State {
        use core::mem::take;
        let groups = take(&mut self.groups)
            .into_iter()
            .map(|(id, m)| (id, GroupMeta::new(GroupKind::Dm { peer: m.peer })))
            .collect();
        State {
            format: STATE_FORMAT,
            account: take(&mut self.account),
            device_id: self.device_id,
            device_seed: self.device_seed,
            identity_seed: self.identity_seed,
            certificate: take(&mut self.certificate),
            trust: take(&mut self.trust).into(),
            groups,
            parts: take(&mut self.parts),
            record_counter: 0,
            mls: take(&mut self.mls),
        }
    }
}

/// State format 2, as the version 2 core wrote it: format 3 without the
/// account record counter.
#[derive(Deserialize)]
struct StateV2 {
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

impl Drop for StateV2 {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.device_seed.zeroize();
        if let Some(seed) = self.identity_seed.as_mut() {
            seed.zeroize();
        }
    }
}

impl StateV2 {
    fn upgrade(mut self) -> State {
        use core::mem::take;
        State {
            format: STATE_FORMAT,
            account: take(&mut self.account),
            device_id: self.device_id,
            device_seed: self.device_seed,
            identity_seed: self.identity_seed,
            certificate: take(&mut self.certificate),
            trust: take(&mut self.trust),
            groups: take(&mut self.groups),
            parts: take(&mut self.parts),
            record_counter: 0,
            mls: take(&mut self.mls),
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
    /// Identity keys in a group that differ from this device's pins. Always
    /// empty in a DM, where such a commit is refused.
    pub identity_changes: Vec<IdentityChange>,
    /// The group's new settings, when the commit changed them.
    pub settings: Option<GroupSettings>,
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
    /// Tests only: build group commits without the admin rule, to check
    /// that every other device refuses them.
    #[cfg(feature = "fuzzing")]
    skip_own_checks: bool,
}

const SETTINGS_TYPE: ExtensionType = ExtensionType::Unknown(GROUP_SETTINGS_EXTENSION);

/// What every leaf supports: this suite, basic credentials, the last-resort
/// key package extension, and the group settings extension.
fn capabilities() -> Capabilities {
    Capabilities::new(
        None,
        Some(&[CIPHERSUITE]),
        Some(&[ExtensionType::LastResort, SETTINGS_TYPE]),
        None,
        Some(&[CredentialType::Basic]),
    )
}

/// The lifetime of every key package this core makes: valid at any clock.
/// OpenMLS checks a key package's lifetime against the receiver's clock
/// when it processes an Add, which would make whether a commit is accepted
/// depend on each device's clock. With this lifetime that check always
/// passes, and in a group every device refuses an Add whose key package
/// has any other lifetime (`docs/wire.md` 7.1), so all of them agree.
fn timeless() -> Lifetime {
    Lifetime::init(0, u64::MAX)
}

fn is_timeless(lifetime: &Lifetime) -> bool {
    lifetime.not_before() == 0 && lifetime.not_after() == u64::MAX
}

/// Whether a leaf declares support for the group settings extension.
fn supports_groups(leaf: &LeafNode) -> bool {
    leaf.capabilities().extensions().contains(&SETTINGS_TYPE)
}

fn create_config(past_epochs: usize) -> MlsGroupCreateConfigBuilder {
    MlsGroupCreateConfig::builder()
        .ciphersuite(CIPHERSUITE)
        .capabilities(capabilities())
        .use_ratchet_tree_extension(true)
        .padding_size(PADDING)
        .max_past_epochs(past_epochs)
        .wire_format_policy(MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY)
}

fn join_config(past_epochs: usize) -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .padding_size(PADDING)
        .max_past_epochs(past_epochs)
        .wire_format_policy(MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .build()
}

/// The group context extensions of a group: the required capability and
/// the settings.
fn group_extensions(settings: &GroupSettings) -> Result<Extensions<GroupContext>> {
    Extensions::from_vec(vec![
        Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
            &[SETTINGS_TYPE],
            &[],
            &[],
        )),
        Extension::Unknown(
            GROUP_SETTINGS_EXTENSION,
            UnknownExtension(settings.to_bytes()),
        ),
    ])
    .map_err(mls)
}

/// Reads a group's settings from its group context extensions. `None` for
/// a DM, which has none. A group's extensions must be exactly the two
/// that `group_extensions` writes.
fn settings_in(extensions: &Extensions<GroupContext>) -> Result<Option<GroupSettings>> {
    let Some(raw) = extensions.unknown(GROUP_SETTINGS_EXTENSION) else {
        return Ok(None);
    };
    let settings = GroupSettings::from_bytes(&raw.0)?;
    let required = extensions.required_capabilities().is_some_and(|r| {
        r.extension_types() == [SETTINGS_TYPE]
            && r.proposal_types().is_empty()
            && r.credential_types().is_empty()
    });
    if !required || extensions.iter().count() != 2 {
        return Err(malformed(
            "group settings",
            "a group's extensions are the required capability and the settings",
        ));
    }
    Ok(Some(settings))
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
            record_counter: 0,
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
            record_counter: 0,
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
        let bad = |e: postcard::Error| malformed("device state", e.to_string());
        let (format, _) = postcard::take_from_bytes::<u32>(bytes).map_err(bad)?;
        match format {
            1 => {
                let v1: StateV1 = postcard::from_bytes(bytes).map_err(bad)?;
                debug_assert_eq!(v1.format, 1);
                Ok(v1.upgrade())
            }
            2 => {
                let v2: StateV2 = postcard::from_bytes(bytes).map_err(bad)?;
                debug_assert_eq!(v2.format, 2);
                Ok(v2.upgrade())
            }
            STATE_FORMAT => postcard::from_bytes(bytes).map_err(bad),
            _ => Err(malformed("device state", "unknown format")),
        }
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
            #[cfg(feature = "fuzzing")]
            skip_own_checks: false,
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

    /// This device, as its certificate names it.
    pub fn device_ref(&self) -> DeviceRef {
        DeviceRef {
            account: self.state.account.clone(),
            device_id: self.state.device_id,
        }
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
                        .key_package_lifetime(timeless())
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
                .key_package_lifetime(timeless())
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
    /// old identity, and a new group replaces each of them. Groups are kept:
    /// an admin lets the person back in. Returns the ids of the DMs it
    /// forgot.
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
                .filter(|(_, m)| m.peer() == Some(account))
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
    /// succeeds. An identity change is an error: this is the rule for DMs,
    /// key packages and the directory.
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

    /// Checks a leaf in a group: like `check_leaf`, but an identity key
    /// that differs from the pin is reported in `changes` and accepted, so
    /// that the outcome does not depend on what this device pinned
    /// (`docs/wire.md` 7.4.4). A second identity key for one account is
    /// left to the caller's check of the whole tree.
    fn check_group_leaf(
        &self,
        credential: &Credential,
        signature_key: &[u8],
        new_pins: &mut BTreeMap<String, [u8; 32]>,
        changes: &mut BTreeSet<IdentityChange>,
    ) -> Result<DeviceCertificate> {
        let cert = certificate_of(credential, signature_key)?;
        let pinned = if cert.account == self.state.account {
            Some(self.own_certificate()?.identity_key)
        } else {
            self.state.trust.get(&cert.account).map(|p| p.identity_key)
        };
        match pinned {
            Some(pinned) if pinned != cert.identity_key => {
                changes.insert(IdentityChange {
                    account: cert.account.clone(),
                    pinned,
                    presented: cert.identity_key,
                });
            }
            Some(_) => {}
            None => {
                new_pins
                    .entry(cert.account.clone())
                    .or_insert(cert.identity_key);
            }
        }
        Ok(cert)
    }

    /// Parses one key package and checks its leaf (`check_leaf`). Returns
    /// the package and the certificate its leaf carries.
    fn check_key_package(
        &self,
        bytes: &[u8],
        new_pins: &mut BTreeMap<String, [u8; 32]>,
    ) -> Result<(KeyPackage, DeviceCertificate)> {
        let kp = KeyPackageIn::tls_deserialize_exact(bytes)
            .map_err(|e| malformed("key package", e.to_string()))?
            .validate(self.provider.crypto(), ProtocolVersion::Mls10)
            .map_err(mls)?;
        if kp.ciphersuite() != CIPHERSUITE {
            return Err(malformed("key package", "unsupported cipher suite"));
        }
        let leaf = kp.leaf_node();
        let cert = self.check_leaf(leaf.credential(), leaf.signature_key().as_slice(), new_pins)?;
        Ok((kp, cert))
    }

    /// The device a key package belongs to, as its own certificate names
    /// it, after the leaf check that adding it runs (`docs/wire.md` 4, rule
    /// 4): the certificate is valid for the leaf's key, and the account's
    /// identity key is this account's, the pinned one, or one not yet
    /// pinned (pinned only when the package is added). The key directory's
    /// label for a package is the server's word: this names the device to
    /// compare with the device list the client checked (`docs/wire.md`
    /// 7.4.5) before it passes the package, and the device, to a call that
    /// adds it. Changes nothing.
    pub fn key_package_device(&self, key_package: &[u8]) -> Result<DeviceRef> {
        let (_, cert) = self.check_key_package(key_package, &mut BTreeMap::new())?;
        Ok(DeviceRef::from(&cert))
    }

    /// Parses and checks key packages for a direct message with `peer`, or
    /// for a group when `peer` is `None`. A group needs key packages that
    /// declare support for the group settings extension. Each package must
    /// be of a device in `expected`, as its own certificate names it
    /// (`docs/wire.md` 7.4.5). Only a rejoin request passes `None`: its
    /// package is bound by the request's signature to a device that is
    /// already in the group.
    fn check_key_packages(
        &self,
        peer: Option<&str>,
        key_packages: &[Vec<u8>],
        expected: Option<&[DeviceRef]>,
        new_pins: &mut BTreeMap<String, [u8; 32]>,
    ) -> Result<(Vec<KeyPackage>, Vec<DeviceRef>)> {
        let mut out = Vec::new();
        let mut refs = Vec::new();
        let mut seen = BTreeSet::new();
        for bytes in key_packages {
            let (kp, cert) = self.check_key_package(bytes, new_pins)?;
            let leaf = kp.leaf_node();
            match peer {
                Some(peer) if cert.account != peer && cert.account != self.state.account => {
                    return Err(Error::Membership(format!(
                        "{} is not part of this conversation",
                        cert.account
                    )));
                }
                None if !supports_groups(leaf) => {
                    return Err(Error::NeedsUpdate {
                        account: cert.account.clone(),
                        device_id: cert.device_id.to_hex(),
                    });
                }
                None if !is_timeless(kp.life_time()) && !self.skipping_own_checks() => {
                    return Err(Error::Membership(
                        "a key package for a group must be valid at any time".into(),
                    ));
                }
                _ => {}
            }
            if cert.account == self.state.account && cert.device_id == self.state.device_id {
                return Err(Error::Membership("a key package of this device".into()));
            }
            if !seen.insert((cert.account.clone(), cert.device_id)) {
                return Err(Error::Membership("two key packages for one device".into()));
            }
            let r = DeviceRef::from(&cert);
            if let Some(expected) = expected
                && !expected.contains(&r)
            {
                return Err(Error::Membership(format!(
                    "a key package is of {} device {}, which was not asked for",
                    r.account,
                    r.device_id.to_hex()
                )));
            }
            refs.push(r);
            out.push(kp);
        }
        Ok((out, refs))
    }

    /// Tests only: whether this device builds commits without the group
    /// rules (`skip_own_checks_for_tests`).
    fn skipping_own_checks(&self) -> bool {
        #[cfg(feature = "fuzzing")]
        return self.skip_own_checks;
        #[cfg(not(feature = "fuzzing"))]
        false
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
    /// account's other devices. `expected` holds the devices the caller
    /// means to add, from the device lists it checked; a key package of any
    /// other device, as its own certificate names it, refuses the call
    /// (`docs/wire.md` 7.4.5). A device in `expected` without a package is
    /// not an error. The device merges the commit at once; if the group log
    /// rejects the new group, call `forget_group`.
    pub fn start_dm(
        &mut self,
        peer: &str,
        key_packages: &[Vec<u8>],
        expected: &[DeviceRef],
    ) -> Result<DmStarted> {
        validate_account(peer)?;
        if peer == self.state.account {
            return Err(Error::Membership(
                "a direct message needs another account".into(),
            ));
        }
        self.transact(|d| {
            let mut new_pins = BTreeMap::new();
            let (kps, refs) =
                d.check_key_packages(Some(peer), key_packages, Some(expected), &mut new_pins)?;
            if !refs.iter().any(|r| r.account == peer) {
                return Err(Error::Membership(format!("no device of {peer} to add")));
            }
            let group_id = crate::codec::random::<GROUP_ID_LEN>()?.to_vec();
            let credential = d.credential()?;
            let mut group = MlsGroup::new_with_group_id(
                &d.provider,
                &d.key,
                &create_config(MAX_PAST_EPOCHS).build(),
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
                GroupMeta::new(GroupKind::Dm {
                    peer: peer.to_owned(),
                }),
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
    /// A group's Welcome is refused: see `join_group`.
    pub fn join_dm(&mut self, welcome: &[u8]) -> Result<Joined> {
        self.own_certificate()?;
        self.transact(|d| {
            let MlsMessageBodyIn::Welcome(welcome) = parse_message("welcome", welcome)?.extract()
            else {
                return Err(malformed("welcome", "not a Welcome"));
            };
            let staged = StagedWelcome::new_from_welcome(
                &d.provider,
                &join_config(MAX_PAST_EPOCHS),
                welcome,
                None,
            )
            .map_err(mls)?;
            if staged.group_context().extensions().iter().next().is_some() {
                return Err(Error::Membership(
                    "this Welcome is for a group, not a direct message".into(),
                ));
            }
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
            d.state.groups.insert(
                group_id.clone(),
                GroupMeta::new(GroupKind::Dm { peer: peer.clone() }),
            );
            members.sort();
            Ok(Joined {
                group_id: GroupIdBytes(group_id),
                peer,
                members,
            })
        })
    }

    /// The direct messages this device is in, with the other account of
    /// each. Groups are listed by `conversations`.
    pub fn groups(&self) -> Vec<(GroupIdBytes, String)> {
        self.state
            .groups
            .iter()
            .filter_map(|(id, m)| Some((GroupIdBytes(id.clone()), m.peer()?.to_owned())))
            .collect()
    }

    /// Every conversation this device is in: DMs and groups.
    pub fn conversations(&self) -> Result<Vec<Conversation>> {
        self.state
            .groups
            .iter()
            .map(|(id, m)| {
                let group_id = GroupIdBytes(id.clone());
                Ok(match &m.kind {
                    GroupKind::Dm { peer } => Conversation::Dm {
                        group_id,
                        peer: peer.clone(),
                    },
                    GroupKind::Group => Conversation::Group {
                        settings: self.group_settings(&group_id)?,
                        group_id,
                    },
                })
            })
            .collect()
    }

    /// Whether a group is a group of several accounts, not a DM.
    pub fn is_group(&self, group_id: &GroupIdBytes) -> Result<bool> {
        Ok(self.meta(group_id)?.kind == GroupKind::Group)
    }

    /// A value every member computes alike for the current epoch: two
    /// devices with the same value are in the same state of the group.
    pub fn epoch_authenticator(&self, group_id: &GroupIdBytes) -> Result<Vec<u8>> {
        Ok(self
            .load_group(group_id)?
            .epoch_authenticator()
            .as_slice()
            .to_vec())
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
            if d.meta(group_id)?.kind == GroupKind::Group {
                d.check_can_send(&group)?;
            }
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

    /// Remembers the bytes of the commit this device just made, so that it
    /// recognises it among the candidates for its epoch.
    fn hold_pending(&mut self, group_id: &GroupIdBytes, commit: &Commit) -> Result<()> {
        let meta = self
            .state
            .groups
            .get_mut(&group_id.0)
            .ok_or(Error::UnknownGroup)?;
        meta.pending = Some(commit.commit.clone());
        Ok(())
    }

    fn clear_pending(&mut self, group_id: &GroupIdBytes) {
        if let Some(meta) = self.state.groups.get_mut(&group_id.0) {
            meta.pending = None;
        }
    }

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

    /// Adds devices to a conversation. In a DM: the peer's new devices or
    /// this account's. In a group also devices of new accounts, which needs
    /// an admin (`docs/wire.md` 7.4.3).
    ///
    /// Each key package must be of a device in `expected`, as the package's
    /// own certificate names it, or nothing is added: a server that labels
    /// a signed-out device's package, or another account's, with a listed
    /// device's id gets an error instead of that device in the group
    /// (`docs/wire.md` 7.4.5). `expected` holds the devices the caller
    /// means to add, from the device lists it checked; a device in it
    /// without a package is not an error.
    pub fn add_devices(
        &mut self,
        group_id: &GroupIdBytes,
        key_packages: &[Vec<u8>],
        expected: &[DeviceRef],
    ) -> Result<Commit> {
        self.transact(|d| {
            let peer = d.meta(group_id)?.peer().map(str::to_owned);
            let mut new_pins = BTreeMap::new();
            let (kps, refs) =
                d.check_key_packages(peer.as_deref(), key_packages, Some(expected), &mut new_pins)?;
            if peer.is_some() && !new_pins.is_empty() {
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
            d.check_own_commit(group_id, &group)?;
            for (account, key) in new_pins {
                d.state.trust.pin_new(&account, key);
            }
            let out = Self::commit_out(group_id, epoch, &commit, Some(welcome), group_info)?;
            d.hold_pending(group_id, &out)?;
            Ok(out)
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
            d.check_own_commit(group_id, &group)?;
            let out = Self::commit_out(group_id, epoch, &commit, welcome, group_info)?;
            d.hold_pending(group_id, &out)?;
            Ok(out)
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
            d.check_own_commit(group_id, &group)?;
            let out = Self::commit_out(group_id, epoch, &commit, welcome, group_info)?;
            d.hold_pending(group_id, &out)?;
            Ok(out)
        })
    }

    /// The group log accepted this device's pending commit: apply it. Only
    /// for a DM whose log is one backend's database (`docs/wire.md` 7.3);
    /// everywhere else `apply_candidates` decides.
    pub fn confirm_commit(&mut self, group_id: &GroupIdBytes) -> Result<()> {
        if self.meta(group_id)?.kind == GroupKind::Group {
            return Err(Error::State(
                "a group settles commits with apply_candidates, not confirm_commit",
            ));
        }
        self.transact(|d| {
            let mut group = d.load_group(group_id)?;
            if group.pending_commit().is_none() {
                return Err(Error::State("no pending commit"));
            }
            group.merge_pending_commit(&d.provider).map_err(mls)?;
            d.clear_pending(group_id);
            Ok(())
        })
    }

    /// The group log rejected this device's pending commit (another commit
    /// won the epoch): drop it, process the winner, and try again. In a
    /// group, use it only for a commit that was never sent: a sent commit
    /// may still win, and `apply_candidates` settles it.
    pub fn discard_commit(&mut self, group_id: &GroupIdBytes) -> Result<()> {
        self.transact(|d| {
            let mut group = d.load_group(group_id)?;
            group
                .clear_pending_commit(d.provider.storage())
                .map_err(mls)?;
            d.clear_pending(group_id);
            Ok(())
        })
    }

    /// Applies one commit that another device made. A device holding a
    /// pending commit settles the epoch with `apply_candidates` instead.
    pub fn process_commit(&mut self, commit: &[u8]) -> Result<CommitApplied> {
        let message = parse_message("commit", commit)?;
        let protocol = message.try_into_protocol_message().map_err(mls)?;
        let group_id = GroupIdBytes(protocol.group_id().as_slice().to_vec());
        self.transact(|d| {
            let group = d.load_group(&group_id)?;
            if group.pending_commit().is_some() {
                return Err(Error::State(
                    "this device has a pending commit: confirm or discard it first",
                ));
            }
            d.apply_commit(&group_id, group, protocol)
        })
    }

    /// Processes, checks and merges a commit from another member. Runs
    /// inside a transaction: any error leaves the device as it was.
    fn apply_commit(
        &mut self,
        group_id: &GroupIdBytes,
        mut group: MlsGroup,
        protocol: ProtocolMessage,
    ) -> Result<CommitApplied> {
        let kind = self.meta(group_id)?.kind.clone();
        let processed = group
            .process_message(&self.provider, protocol)
            .map_err(mls)?;
        let Sender::Member(committer_index) = *processed.sender() else {
            return Err(Error::Membership("only members commit".into()));
        };
        let staged = match processed.into_content() {
            ProcessedMessageContent::StagedCommitMessage(staged) => staged,
            ProcessedMessageContent::OwnPrivateMessage => {
                return Err(Error::State(
                    "a commit in this device's name that is not its pending commit",
                ));
            }
            _ => return Err(malformed("commit", "not a commit")),
        };
        let check = match &kind {
            GroupKind::Dm { peer } => {
                self.check_dm_commit(&group, committer_index, &staged, peer)?
            }
            GroupKind::Group => self.check_group_commit(&group, committer_index, &staged)?,
        };
        let me = DeviceRef {
            account: self.state.account.clone(),
            device_id: self.state.device_id,
        };
        let removed_self = check.removed.contains(&me);
        group
            .merge_staged_commit(&self.provider, *staged)
            .map_err(mls)?;
        for (account, key) in check.new_pins {
            self.state.trust.pin_new(&account, key);
        }
        if let Some(meta) = self.state.groups.get_mut(&group_id.0) {
            meta.pending = None;
            meta.rejoin = None;
        }
        Ok(CommitApplied {
            group_id: group_id.clone(),
            epoch: group.epoch().as_u64(),
            committer: DeviceRef::from(&check.committer),
            added: check.added,
            removed: check.removed,
            removed_self,
            identity_changes: check.identity_changes,
            settings: check.settings,
        })
    }

    /// The rules of a DM for a commit another member made
    /// (`docs/wire.md` 7.3).
    fn check_dm_commit(
        &self,
        group: &MlsGroup,
        committer_index: LeafNodeIndex,
        staged: &StagedCommit,
        peer: &str,
    ) -> Result<CommitCheck> {
        let d = self;
        {
            let members: BTreeMap<_, _> = d.member_certificates(group)?.into_iter().collect();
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
            added.sort();
            removed.sort();
            Ok(CommitCheck {
                committer,
                added,
                removed,
                new_pins,
                identity_changes: Vec::new(),
                settings: None,
            })
        }
    }
}

/// What checking a commit found, before it is merged.
struct CommitCheck {
    committer: DeviceCertificate,
    added: Vec<DeviceRef>,
    removed: Vec<DeviceRef>,
    new_pins: BTreeMap<String, [u8; 32]>,
    identity_changes: Vec<IdentityChange>,
    settings: Option<GroupSettings>,
}

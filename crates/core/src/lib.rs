//! IRCord's end-to-end encryption core.
//!
//! One library, used natively by the GPUI client and as WebAssembly by the
//! web client. It holds the keys, runs MLS (RFC 9420) through OpenMLS, and
//! reads and writes the `+ircord/e2ee` tag. It does no I/O: the host moves
//! the bytes it produces to the backend and to IRC, and keeps the state blob
//! it hands over through [`Storage`].
//!
//! The wire format is specified in `docs/wire.md`. This crate is
//! experimental and has not been reviewed.
//!
//! Direct messages are MLS groups of two accounts; groups hold up to 32
//! accounts, with a title and admins inside MLS. Commits are settled by
//! [`Device::apply_candidates`]: every device tries the candidates for an
//! epoch in the order the IRC server stamped them and applies the first one
//! it accepts, and acceptance depends only on the group and the commit.
//!
//! A sketch of a direct message between two accounts:
//!
//! ```
//! use ircord_e2ee::{Device, MemoryStorage, Payload, Received};
//!
//! let mut alice = Device::create_account(MemoryStorage::new(), "alice")?;
//! let mut bob = Device::create_account(MemoryStorage::new(), "bob")?;
//!
//! // Bob's client publishes key packages to the key directory.
//! let bob_kps = bob.key_packages(1)?;
//!
//! // Alice starts the conversation with the devices Bob's checked device
//! // list names; the Welcome goes through the group log.
//! let started = alice.start_dm("bob", &bob_kps, &[bob.device_ref()])?;
//! bob.join_dm(&started.welcome)?;
//!
//! // Each tag value is sent as one PRIVMSG's +ircord/e2ee tag.
//! let tags = alice.encrypt(&started.group_id, &Payload::text("hello")?)?;
//! let Received::Message { payload, .. } = bob.receive(&tags[0], "alice")? else {
//!     unreachable!()
//! };
//! # let _ = payload;
//! # Ok::<(), ircord_e2ee::Error>(())
//! ```

mod codec;
mod device;
mod envelope;
mod error;
mod file;
mod group;
pub mod handshake;
mod identity;
mod passkey;
mod payload;
mod provider;
mod security_code;
mod storage;
mod trust;

#[cfg(feature = "fuzzing")]
pub mod fuzz;
#[cfg(feature = "test-vectors")]
pub mod test_vectors;

pub use device::{
    Accepted, Commit, CommitApplied, Conversation, Device, DeviceListChecked, DeviceRef, DmStarted,
    GROUP_ID_LEN, GroupCreated, GroupIdBytes, GroupJoined, IdentityChange, Joined, Received,
    RecordOpened, Resolution,
};
pub use envelope::{
    Class, DEFAULT_TAG_BUDGET, ENVELOPE_VERSION, Envelope, MAX_TAG_VALUE_LEN, PLACEHOLDER_BODY,
    TAG_NAME,
};
pub use error::{Error, Result};
pub use file::{FILE_KEY_LEN, FILE_NONCE_LEN, FILE_TAG_LEN, SealedFile, open_file, seal_file};
pub use group::{
    Admin, DeviceList, GROUP_FORMAT_VERSION, GROUP_SETTINGS_EXTENSION, GroupSettings,
    MAX_GROUP_ACCOUNTS, MAX_GROUP_DEVICES, MAX_LISTED_DEVICES, MAX_TITLE_LEN, RejoinRequest,
};
pub use identity::{
    AccountIdentity, CERTIFICATE_VERSION, CertificateRequest, DeviceCertificate, DeviceId,
    DeviceKey, MAX_ACCOUNT_LEN, validate_account,
};
pub use passkey::{
    AccountRecord, HandoffKey, MAX_CREDENTIAL_ID_LEN, MAX_RECORD_COUNTER, MAX_RECORD_LEN,
    PASSKEY_VERSION, PRF_INPUT, PRF_LEN, PasskeyUnlock, PasskeyWrap, seal_handoff,
};
pub use payload::{
    Attachment, Body, ControlOp, Gif, Kind, MAX_PARTS, MAX_PAYLOAD_LEN, MessageId, PAYLOAD_VERSION,
    Part, Payload,
};
pub use security_code::{CODE_DIGITS, SecurityCode, fingerprint};
pub use storage::{MemoryStorage, Storage};
pub use trust::{ListSeen, Pin, Trust, TrustStore};

/// The one cipher suite every group uses:
/// `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`.
pub const CIPHERSUITE: openmls::prelude::Ciphersuite =
    openmls::prelude::Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;

/// Application messages are padded to a multiple of this many bytes.
pub const PADDING: usize = 64;

/// How many past epochs' keys a device keeps in a DM, so that a message sent
/// just before a commit still decrypts after it.
pub const MAX_PAST_EPOCHS: usize = 5;

/// How many past epochs' keys a device keeps in a group, where more members
/// commit and a device catching up works through more epochs.
pub const GROUP_PAST_EPOCHS: usize = 16;

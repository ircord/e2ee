use thiserror::Error;

use crate::device::Admission;

/// Everything that can go wrong in the core.
///
/// Errors that a client must show to the person (an identity change, a sender
/// mismatch) have their own variants; the rest are grouped by where they come
/// from.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Bytes or text did not follow the wire specification.
    #[error("malformed {what}: {detail}")]
    Malformed { what: &'static str, detail: String },

    /// A value is larger than the specification allows.
    #[error("{what} is too large: {len} > {max}")]
    TooLarge {
        what: &'static str,
        len: usize,
        max: usize,
    },

    /// A device certificate's signature does not verify, or the certificate
    /// does not belong to the key that presents it.
    #[error("invalid device certificate: {0}")]
    InvalidCertificate(&'static str),

    /// An account presented an identity key other than the one pinned for it.
    /// The client shows this as "started fresh" and must not continue until
    /// the person acknowledges it (see `Device::accept_identity_change`).
    #[error("the identity key of {account} changed")]
    IdentityChanged {
        account: String,
        pinned: [u8; 32],
        presented: [u8; 32],
    },

    /// The MLS sender of a message is not the IRC account that delivered it.
    #[error("message from {credential} arrived as {irc_account}")]
    SenderMismatch {
        credential: String,
        irc_account: String,
    },

    /// A group change or a Welcome would put an account into a direct
    /// message that does not belong there.
    #[error("not allowed in this conversation: {0}")]
    Membership(String),

    /// A device's key package predates groups: it does not declare support
    /// for the group settings extension, so it cannot be added to a group
    /// until it publishes new key packages.
    #[error("a device of {account} needs an update to join encrypted groups")]
    NeedsUpdate { account: String, device_id: String },

    /// No device of the accounts a call needs may be added now. Each
    /// admission says why: the account's list did not check, or each of its
    /// devices was held back (`Device::admit`).
    #[error("no device of {} may be added now", accounts(.0))]
    NotAdmitted(Vec<Admission>),

    /// The committer of a group change is not allowed to make it: only
    /// admins add and remove other accounts and change the group's settings.
    #[error("not allowed in this group: {0}")]
    NotAdmin(String),

    /// A passkey's copy of the identity key, the account record, or a
    /// passkey hand-off does not open, or belongs to another account or
    /// identity key (`docs/wire.md` section 12).
    #[error("passkey: {0}")]
    Passkey(&'static str),

    /// The operation needs state this device does not have.
    #[error("{0}")]
    State(&'static str),

    /// No group with this id is known on this device.
    #[error("unknown group")]
    UnknownGroup,

    /// A message or commit was rejected by MLS (wrong epoch, replay,
    /// tampering, a message older than the kept epochs, ...).
    #[error("mls: {0}")]
    Mls(String),

    /// The storage the host provided failed.
    #[error("storage: {0}")]
    Storage(String),

    /// The platform's random number generator failed.
    #[error("random number generator failed")]
    Random,
}

fn accounts(admissions: &[Admission]) -> String {
    admissions
        .iter()
        .map(|a| a.account.as_str())
        .collect::<Vec<_>>()
        .join(", ")
}

pub type Result<T, E = Error> = core::result::Result<T, E>;

pub(crate) fn malformed(what: &'static str, detail: impl Into<String>) -> Error {
    Error::Malformed {
        what,
        detail: detail.into(),
    }
}

pub(crate) fn mls(err: impl core::fmt::Debug) -> Error {
    Error::Mls(format!("{err:?}"))
}

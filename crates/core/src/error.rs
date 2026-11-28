use thiserror::Error;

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

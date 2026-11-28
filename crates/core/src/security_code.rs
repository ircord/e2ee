//! Security codes for verifying a peer in person or over another channel.
//!
//! Both people's clients derive the same code from the two accounts and their
//! identity keys; see `docs/wire.md` for the derivation.

use sha2::{Digest, Sha256, Sha512};

use crate::codec::hex;
use crate::error::Result;
use crate::identity::validate_account;

const FINGERPRINT_LABEL: &[u8] = b"ircord-e2ee/1 fingerprint";
const CODE_LABEL: &[u8] = b"ircord-e2ee/1 security code";

/// Number of decimal digits in a security code.
pub const CODE_DIGITS: usize = 60;

/// The code two people compare. It is the same on both sides.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecurityCode {
    digest: [u8; 64],
}

/// One account's fingerprint: a hash of its name and identity key.
pub fn fingerprint(account: &str, identity_key: &[u8; 32]) -> Result<[u8; 32]> {
    validate_account(account)?;
    let mut h = Sha256::new();
    h.update(FINGERPRINT_LABEL);
    h.update([0, account.len() as u8]);
    h.update(account.as_bytes());
    h.update(identity_key);
    Ok(h.finalize().into())
}

impl SecurityCode {
    /// Derives the code for two accounts. The order of the arguments does not
    /// matter.
    pub fn derive(a: (&str, &[u8; 32]), b: (&str, &[u8; 32])) -> Result<Self> {
        let fa = fingerprint(a.0, a.1)?;
        let fb = fingerprint(b.0, b.1)?;
        let (lo, hi) = if fa <= fb { (fa, fb) } else { (fb, fa) };
        let mut h = Sha512::new();
        h.update(CODE_LABEL);
        h.update([0]);
        h.update(lo);
        h.update(hi);
        Ok(Self {
            digest: h.finalize().into(),
        })
    }

    /// Twelve groups of five digits, to read out.
    pub fn groups(&self) -> [String; 12] {
        core::array::from_fn(|i| {
            let chunk = &self.digest[i * 5..i * 5 + 5];
            let n = chunk.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
            format!("{:05}", n % 100_000)
        })
    }

    /// The 60 digits with a space between groups.
    pub fn digits(&self) -> String {
        self.groups().join(" ")
    }

    /// The text to put in a QR code. The scanning client derives its own
    /// code and compares this text with its own `qr_payload` exactly.
    pub fn qr_payload(&self) -> String {
        format!("ircord-e2ee:1:{}", hex(&self.digest[..32]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symmetric_and_key_dependent() {
        let a = SecurityCode::derive(("alice", &[1; 32]), ("bob", &[2; 32])).unwrap();
        let b = SecurityCode::derive(("bob", &[2; 32]), ("alice", &[1; 32])).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.digits().replace(' ', "").len(), CODE_DIGITS);
        let c = SecurityCode::derive(("alice", &[1; 32]), ("bob", &[3; 32])).unwrap();
        assert_ne!(a.digits(), c.digits());
        assert_ne!(a.qr_payload(), c.qr_payload());
        let d = SecurityCode::derive(("alicf", &[1; 32]), ("bob", &[2; 32])).unwrap();
        assert_ne!(a, d);
    }
}

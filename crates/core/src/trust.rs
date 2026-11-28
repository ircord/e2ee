//! Pinned identity keys: trust on first use, explicit verification, and
//! detection of an identity change.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// What this device knows about one account's identity key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pin {
    pub identity_key: [u8; 32],
    /// Set when the person compared security codes with this account.
    pub verified: bool,
}

/// The identity keys this device has pinned, by account.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustStore {
    pins: BTreeMap<String, Pin>,
}

/// The outcome of checking an identity key against the store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trust {
    /// The key matches the pin.
    Pinned { verified: bool },
    /// The account was not pinned yet; the key will be pinned when the
    /// operation that presented it succeeds.
    FirstSeen,
}

impl TrustStore {
    pub fn get(&self, account: &str) -> Option<&Pin> {
        self.pins.get(account)
    }

    pub fn accounts(&self) -> impl Iterator<Item = (&str, &Pin)> {
        self.pins.iter().map(|(a, p)| (a.as_str(), p))
    }

    /// Checks `identity_key` for `account` without changing the store.
    pub fn check(&self, account: &str, identity_key: &[u8; 32]) -> Result<Trust> {
        match self.pins.get(account) {
            None => Ok(Trust::FirstSeen),
            Some(pin) if &pin.identity_key == identity_key => Ok(Trust::Pinned {
                verified: pin.verified,
            }),
            Some(pin) => Err(Error::IdentityChanged {
                account: account.to_owned(),
                pinned: pin.identity_key,
                presented: *identity_key,
            }),
        }
    }

    /// Pins a key for an account that has none. Never replaces a pin.
    pub(crate) fn pin_new(&mut self, account: &str, identity_key: [u8; 32]) {
        self.pins.entry(account.to_owned()).or_insert(Pin {
            identity_key,
            verified: false,
        });
    }

    /// Replaces the pin after the person acknowledged that the account
    /// started fresh. The verified mark does not carry over.
    pub(crate) fn replace(&mut self, account: &str, identity_key: [u8; 32]) {
        self.pins.insert(
            account.to_owned(),
            Pin {
                identity_key,
                verified: false,
            },
        );
    }

    pub(crate) fn set_verified(&mut self, account: &str, verified: bool) -> Result<()> {
        match self.pins.get_mut(account) {
            Some(pin) => {
                pin.verified = verified;
                Ok(())
            }
            None => Err(Error::State("no identity is pinned for that account")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_use_then_pinned_then_changed() {
        let mut store = TrustStore::default();
        assert_eq!(store.check("bob", &[1; 32]).unwrap(), Trust::FirstSeen);
        store.pin_new("bob", [1; 32]);
        assert_eq!(
            store.check("bob", &[1; 32]).unwrap(),
            Trust::Pinned { verified: false }
        );
        assert!(matches!(
            store.check("bob", &[2; 32]),
            Err(Error::IdentityChanged { .. })
        ));
        store.pin_new("bob", [2; 32]);
        assert_eq!(store.get("bob").unwrap().identity_key, [1; 32]);
    }

    #[test]
    fn replacing_drops_verification() {
        let mut store = TrustStore::default();
        store.pin_new("bob", [1; 32]);
        store.set_verified("bob", true).unwrap();
        store.replace("bob", [2; 32]);
        assert_eq!(
            store.check("bob", &[2; 32]).unwrap(),
            Trust::Pinned { verified: false }
        );
    }
}

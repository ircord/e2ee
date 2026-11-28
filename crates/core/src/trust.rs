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

/// The newest signed device list seen for an account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListSeen {
    pub counter: u64,
    pub digest: [u8; 32],
}

/// The identity keys this device has pinned, by account, and the newest
/// device list seen for each.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustStore {
    pins: BTreeMap<String, Pin>,
    lists: BTreeMap<String, ListSeen>,
}

/// The trust store as state format 1 kept it.
#[derive(Default, Deserialize)]
pub(crate) struct TrustStoreV1 {
    pins: BTreeMap<String, Pin>,
}

impl From<TrustStoreV1> for TrustStore {
    fn from(v1: TrustStoreV1) -> Self {
        Self {
            pins: v1.pins,
            lists: BTreeMap::new(),
        }
    }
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

    /// The newest device list seen for an account.
    pub fn device_list(&self, account: &str) -> Option<&ListSeen> {
        self.lists.get(account)
    }

    /// Records a device list after checking it is not older than, or
    /// different from, one already seen with the same counter.
    pub(crate) fn see_list(&mut self, account: &str, counter: u64, digest: [u8; 32]) -> Result<()> {
        if let Some(seen) = self.lists.get(account) {
            if counter < seen.counter {
                return Err(Error::Membership(format!(
                    "an older device list for {account}: {counter} < {}",
                    seen.counter
                )));
            }
            if counter == seen.counter && digest != seen.digest {
                return Err(Error::Membership(format!(
                    "two device lists for {account} with counter {counter}"
                )));
            }
        }
        self.lists
            .insert(account.to_owned(), ListSeen { counter, digest });
        Ok(())
    }

    /// Replaces the pin after the person acknowledged that the account
    /// started fresh. The verified mark does not carry over, and neither
    /// does the device list counter, which belonged to the old identity.
    pub(crate) fn replace(&mut self, account: &str, identity_key: [u8; 32]) {
        self.lists.remove(account);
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
    fn device_lists_only_move_forward() {
        let mut store = TrustStore::default();
        store.see_list("bob", 2, [1; 32]).unwrap();
        store.see_list("bob", 2, [1; 32]).unwrap();
        assert!(store.see_list("bob", 2, [2; 32]).is_err());
        assert!(store.see_list("bob", 1, [3; 32]).is_err());
        store.see_list("bob", 3, [3; 32]).unwrap();
        assert_eq!(store.device_list("bob").unwrap().counter, 3);
        store.replace("bob", [9; 32]);
        assert!(store.device_list("bob").is_none());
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

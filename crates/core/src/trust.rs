//! Pinned identity keys: trust on first use, explicit verification, and
//! detection of an identity change.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::device::ListRefused;
use crate::error::{Error, Result};
use crate::identity::DeviceId;

/// What this device knows about one account's identity key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pin {
    pub identity_key: [u8; 32],
    /// Set when the person compared security codes with this account.
    pub verified: bool,
}

/// The newest signed device list checked for an account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListSeen {
    pub counter: u64,
    pub digest: [u8; 32],
    /// The devices the list names. Empty for a list recorded by state
    /// format 2 or 3, which kept only the counter and digest: they are
    /// filled in when the same list is checked again.
    pub devices: Vec<DeviceId>,
}

/// The identity keys this device has pinned, by account, and the newest
/// device list checked for each.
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

/// A device list as state formats 2 and 3 kept it: no devices.
#[derive(Deserialize)]
struct ListSeenV2 {
    counter: u64,
    digest: [u8; 32],
}

/// The trust store as state formats 2 and 3 kept it.
#[derive(Default, Deserialize)]
pub(crate) struct TrustStoreV2 {
    pins: BTreeMap<String, Pin>,
    lists: BTreeMap<String, ListSeenV2>,
}

impl From<TrustStoreV2> for TrustStore {
    fn from(v2: TrustStoreV2) -> Self {
        Self {
            pins: v2.pins,
            lists: v2
                .lists
                .into_iter()
                .map(|(account, l)| {
                    let seen = ListSeen {
                        counter: l.counter,
                        digest: l.digest,
                        devices: Vec::new(),
                    };
                    (account, seen)
                })
                .collect(),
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

    /// The newest device list checked for an account.
    pub fn device_list(&self, account: &str) -> Option<&ListSeen> {
        self.lists.get(account)
    }

    /// Whether a device list may follow the one recorded for the account:
    /// not older, and not other contents under the same counter.
    pub(crate) fn compare_list(
        &self,
        account: &str,
        counter: u64,
        digest: &[u8; 32],
    ) -> core::result::Result<(), ListRefused> {
        match self.lists.get(account) {
            Some(seen) if counter < seen.counter => Err(ListRefused::Older),
            Some(seen) if counter == seen.counter && *digest != seen.digest => {
                Err(ListRefused::Conflicting)
            }
            _ => Ok(()),
        }
    }

    /// Records a device list that `compare_list` let through.
    pub(crate) fn record_list(
        &mut self,
        account: &str,
        counter: u64,
        digest: [u8; 32],
        devices: &[DeviceId],
    ) {
        self.lists.insert(
            account.to_owned(),
            ListSeen {
                counter,
                digest,
                devices: devices.to_vec(),
            },
        );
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
        let ids = [DeviceId([1; 16])];
        assert_eq!(store.compare_list("bob", 2, &[1; 32]), Ok(()));
        store.record_list("bob", 2, [1; 32], &ids);
        assert_eq!(store.compare_list("bob", 2, &[1; 32]), Ok(()));
        assert_eq!(
            store.compare_list("bob", 2, &[2; 32]),
            Err(ListRefused::Conflicting)
        );
        assert_eq!(
            store.compare_list("bob", 1, &[3; 32]),
            Err(ListRefused::Older)
        );
        store.record_list("bob", 3, [3; 32], &ids);
        assert_eq!(store.device_list("bob").unwrap().counter, 3);
        assert_eq!(store.device_list("bob").unwrap().devices, ids);
        store.replace("bob", [9; 32]);
        assert!(store.device_list("bob").is_none());
    }

    #[test]
    fn older_formats_keep_pins_marks_and_lists() {
        let pin = |k: u8, verified| Pin {
            identity_key: [k; 32],
            verified,
        };
        let v1 = TrustStoreV1 {
            pins: [("bob".to_string(), pin(1, true))].into(),
        };
        let store: TrustStore = v1.into();
        assert_eq!(store.get("bob"), Some(&pin(1, true)));
        let v2 = TrustStoreV2 {
            pins: [
                ("bob".to_string(), pin(1, true)),
                ("carol".to_string(), pin(2, false)),
            ]
            .into(),
            lists: [(
                "bob".to_string(),
                ListSeenV2 {
                    counter: 7,
                    digest: [3; 32],
                },
            )]
            .into(),
        };
        let store: TrustStore = v2.into();
        assert_eq!(store.get("bob"), Some(&pin(1, true)));
        assert_eq!(store.get("carol"), Some(&pin(2, false)));
        assert_eq!(
            store.device_list("bob"),
            Some(&ListSeen {
                counter: 7,
                digest: [3; 32],
                devices: Vec::new(),
            })
        );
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

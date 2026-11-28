//! The phase 2 structures a device signs or reads: signed device lists,
//! group settings (the group's title and admins, kept inside MLS), and
//! rejoin requests. The byte layouts are in `docs/wire.md`, sections 3.3,
//! 7.4.1 and 7.4.6.

use sha2::{Digest, Sha256};

use crate::codec::{Reader, Writer};
use crate::device::GROUP_ID_LEN;
use crate::error::{Error, Result, malformed};
use crate::identity::{AccountIdentity, DeviceId, account_from, validate_account, verify};

/// Format version of device lists, group settings and rejoin requests.
pub const GROUP_FORMAT_VERSION: u8 = 1;

/// The GroupContext extension type that carries [`GroupSettings`].
pub const GROUP_SETTINGS_EXTENSION: u16 = 0xF2EE;

/// The most devices one signed device list may name.
pub const MAX_LISTED_DEVICES: usize = 64;

/// The most bytes a group title may have.
pub const MAX_TITLE_LEN: usize = 128;

/// The most accounts a group may hold.
pub const MAX_GROUP_ACCOUNTS: usize = 32;

/// The most devices a group may hold.
pub const MAX_GROUP_DEVICES: usize = 128;

const DEVICE_LIST_LABEL: &[u8] = b"ircord-e2ee/2 device list";
const REJOIN_LABEL: &[u8] = b"ircord-e2ee/2 rejoin request";

/// The identity key's signed list of an account's current devices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceList {
    pub account: String,
    pub identity_key: [u8; 32],
    /// Only goes up. A receiver refuses a list older than one it has seen.
    pub counter: u64,
    /// Strictly ascending.
    pub devices: Vec<DeviceId>,
    signature: [u8; 64],
}

impl DeviceList {
    fn body(account: &str, identity_key: &[u8; 32], counter: u64, devices: &[DeviceId]) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(GROUP_FORMAT_VERSION)
            .opaque8(account.as_bytes())
            .fixed(identity_key)
            .u64(counter)
            .u8(devices.len() as u8);
        for d in devices {
            w.fixed(&d.0);
        }
        w.finish()
    }

    /// Signs a list. The devices are sorted and must be 1 to 64 distinct ids.
    pub(crate) fn sign(
        identity: &AccountIdentity,
        account: &str,
        counter: u64,
        devices: &[DeviceId],
    ) -> Result<Self> {
        validate_account(account)?;
        let mut devices = devices.to_vec();
        devices.sort();
        devices.dedup();
        if devices.is_empty() || devices.len() > MAX_LISTED_DEVICES {
            return Err(malformed("device list", "must name 1 to 64 devices"));
        }
        let identity_key = identity.public_key();
        let body = Self::body(account, &identity_key, counter, &devices);
        Ok(Self {
            account: account.to_owned(),
            identity_key,
            counter,
            signature: identity.sign_labeled(DEVICE_LIST_LABEL, &body),
            devices,
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Self::body(
            &self.account,
            &self.identity_key,
            self.counter,
            &self.devices,
        );
        out.extend_from_slice(&self.signature);
        out
    }

    /// A digest of the list, to tell two lists with one counter apart.
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.to_bytes()).into()
    }

    /// Parses a list and checks its signature under the identity key it
    /// names. Whether that key is the right one is the trust store's call.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        const WHAT: &str = "device list";
        let mut r = Reader::new(WHAT, bytes);
        if r.u8()? != GROUP_FORMAT_VERSION {
            return Err(malformed(WHAT, "unknown version"));
        }
        let account = account_from(r.opaque8()?, WHAT)?;
        let identity_key = r.fixed()?;
        let counter = r.u64()?;
        let count = r.u8()? as usize;
        if count == 0 || count > MAX_LISTED_DEVICES {
            return Err(malformed(WHAT, "must name 1 to 64 devices"));
        }
        let mut devices = Vec::with_capacity(count);
        for _ in 0..count {
            let id = DeviceId(r.fixed()?);
            if devices.last().is_some_and(|last| *last >= id) {
                return Err(malformed(WHAT, "device ids are not strictly ascending"));
            }
            devices.push(id);
        }
        let signature = r.fixed()?;
        r.finish()?;
        let body = Self::body(&account, &identity_key, counter, &devices);
        if !verify(&identity_key, DEVICE_LIST_LABEL, &body, &signature) {
            return Err(Error::InvalidCertificate(
                "device list signature does not verify",
            ));
        }
        Ok(Self {
            account,
            identity_key,
            counter,
            devices,
            signature,
        })
    }
}

/// An admin of a group: an account under one identity key. A new identity
/// of the same account is not an admin.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Admin {
    pub account: String,
    pub identity_key: [u8; 32],
}

/// A group's title and admins: the GroupContext extension 0xF2EE.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupSettings {
    pub title: String,
    pub creator: Admin,
    /// Ascending by account, without the creator's account.
    pub admins: Vec<Admin>,
}

fn check_title(title: &str) -> Result<()> {
    if title.len() > MAX_TITLE_LEN {
        return Err(Error::TooLarge {
            what: "group title",
            len: title.len(),
            max: MAX_TITLE_LEN,
        });
    }
    if title.chars().any(char::is_control) {
        return Err(malformed("group settings", "title has a control character"));
    }
    Ok(())
}

impl GroupSettings {
    pub(crate) fn new(title: &str, creator: Admin) -> Result<Self> {
        let settings = Self {
            title: title.to_owned(),
            creator,
            admins: Vec::new(),
        };
        settings.check()?;
        Ok(settings)
    }

    pub(crate) fn check(&self) -> Result<()> {
        check_title(&self.title)?;
        validate_account(&self.creator.account)?;
        if self.admins.len() >= MAX_GROUP_ACCOUNTS {
            return Err(malformed("group settings", "too many admins"));
        }
        for (i, a) in self.admins.iter().enumerate() {
            validate_account(&a.account)?;
            if a.account == self.creator.account {
                return Err(malformed(
                    "group settings",
                    "the creator is listed as admin",
                ));
            }
            if i > 0 && self.admins[i - 1].account >= a.account {
                return Err(malformed("group settings", "admins out of order or twice"));
            }
        }
        Ok(())
    }

    /// Whether this account, under this identity key, is the creator or an
    /// admin.
    pub fn names_admin(&self, account: &str, identity_key: &[u8; 32]) -> bool {
        let is = |a: &Admin| a.account == account && a.identity_key == *identity_key;
        is(&self.creator) || self.admins.iter().any(is)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        let admin = |w: &mut Writer, a: &Admin| {
            w.opaque8(a.account.as_bytes()).fixed(&a.identity_key);
        };
        w.u8(GROUP_FORMAT_VERSION).opaque8(self.title.as_bytes());
        admin(&mut w, &self.creator);
        w.u8(self.admins.len() as u8);
        for a in &self.admins {
            admin(&mut w, a);
        }
        w.finish()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        const WHAT: &str = "group settings";
        let mut r = Reader::new(WHAT, bytes);
        if r.u8()? != GROUP_FORMAT_VERSION {
            return Err(malformed(WHAT, "unknown version"));
        }
        let title = core::str::from_utf8(r.opaque8()?)
            .map_err(|_| malformed(WHAT, "title is not UTF-8"))?
            .to_owned();
        let admin = |r: &mut Reader| -> Result<Admin> {
            Ok(Admin {
                account: account_from(r.opaque8()?, WHAT)?,
                identity_key: r.fixed()?,
            })
        };
        let creator = admin(&mut r)?;
        let count = r.u8()? as usize;
        if count >= MAX_GROUP_ACCOUNTS {
            return Err(malformed(WHAT, "too many admins"));
        }
        let admins = (0..count)
            .map(|_| admin(&mut r))
            .collect::<Result<Vec<_>>>()?;
        r.finish()?;
        let settings = Self {
            title,
            creator,
            admins,
        };
        settings.check()?;
        Ok(settings)
    }
}

/// A device's request to be taken back into a group it lost step with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RejoinRequest {
    pub group_id: [u8; GROUP_ID_LEN],
    /// The last epoch the device had.
    pub epoch: u64,
    /// A fresh key package: the bare `KeyPackage`, as in the key directory.
    pub key_package: Vec<u8>,
    signature: [u8; 64],
}

/// The largest key package a rejoin request may carry.
const MAX_KEY_PACKAGE_LEN: usize = 16 * 1024;

impl RejoinRequest {
    fn body(group_id: &[u8; GROUP_ID_LEN], epoch: u64, key_package: &[u8]) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(GROUP_FORMAT_VERSION)
            .fixed(group_id)
            .u64(epoch)
            .opaque24(key_package);
        w.finish()
    }

    pub(crate) fn sign(
        key: &crate::identity::DeviceKey,
        group_id: [u8; GROUP_ID_LEN],
        epoch: u64,
        key_package: Vec<u8>,
    ) -> Self {
        let body = Self::body(&group_id, epoch, &key_package);
        Self {
            group_id,
            epoch,
            signature: key.sign_labeled(REJOIN_LABEL, &body),
            key_package,
        }
    }

    /// Checks the signature against the device key the key package's leaf
    /// names. The caller has parsed the key package to find that key.
    pub(crate) fn verify(&self, device_key: &[u8; 32]) -> Result<()> {
        let body = Self::body(&self.group_id, self.epoch, &self.key_package);
        if verify(device_key, REJOIN_LABEL, &body, &self.signature) {
            Ok(())
        } else {
            Err(Error::InvalidCertificate(
                "rejoin request signature does not verify",
            ))
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Self::body(&self.group_id, self.epoch, &self.key_package);
        out.extend_from_slice(&self.signature);
        out
    }

    /// Parses a request. The signature is checked by the member that
    /// handles it, against the key package's leaf.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        const WHAT: &str = "rejoin request";
        let mut r = Reader::new(WHAT, bytes);
        if r.u8()? != GROUP_FORMAT_VERSION {
            return Err(malformed(WHAT, "unknown version"));
        }
        let group_id = r.fixed()?;
        let epoch = r.u64()?;
        let key_package = r.opaque24()?;
        if key_package.is_empty() || key_package.len() > MAX_KEY_PACKAGE_LEN {
            return Err(malformed(WHAT, "key package is empty or too large"));
        }
        let key_package = key_package.to_vec();
        let signature = r.fixed()?;
        r.finish()?;
        Ok(Self {
            group_id,
            epoch,
            key_package,
            signature,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(seeds: &[u8]) -> Vec<DeviceId> {
        seeds.iter().map(|s| DeviceId([*s; 16])).collect()
    }

    #[test]
    fn device_list_round_trip_and_tampering() {
        let identity = AccountIdentity::from_seed(&[1; 32]);
        let list = DeviceList::sign(&identity, "alice", 7, &ids(&[3, 1, 2, 1])).unwrap();
        assert_eq!(list.devices, ids(&[1, 2, 3]));
        let bytes = list.to_bytes();
        assert_eq!(DeviceList::from_bytes(&bytes).unwrap(), list);
        for i in 0..bytes.len() {
            let mut bad = bytes.clone();
            bad[i] ^= 1;
            assert!(DeviceList::from_bytes(&bad).is_err(), "byte {i}");
        }
        assert!(DeviceList::sign(&identity, "alice", 1, &[]).is_err());
    }

    #[test]
    fn settings_round_trip_and_rules() {
        let admin = |a: &str, k: u8| Admin {
            account: a.into(),
            identity_key: [k; 32],
        };
        let mut s = GroupSettings::new("Weekend plans", admin("alice", 1)).unwrap();
        s.admins = vec![admin("bob", 2), admin("carol", 3)];
        s.check().unwrap();
        assert_eq!(GroupSettings::from_bytes(&s.to_bytes()).unwrap(), s);
        assert!(s.names_admin("bob", &[2; 32]));
        assert!(!s.names_admin("bob", &[9; 32]));
        assert!(s.names_admin("alice", &[1; 32]));
        let mut bad = s.clone();
        bad.admins.reverse();
        assert!(GroupSettings::from_bytes(&bad.to_bytes()).is_err());
        let mut bad = s.clone();
        bad.admins.push(admin("alice", 1));
        assert!(bad.check().is_err());
        assert!(GroupSettings::new("a\nb", admin("alice", 1)).is_err());
        assert!(GroupSettings::new(&"x".repeat(129), admin("alice", 1)).is_err());
    }
}

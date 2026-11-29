//! Tests only: a key directory that answers as an honest server would, so
//! that tests, the fuzz fixtures and the vector generator get device lists
//! and answers the way a client does.

use std::collections::BTreeMap;

use crate::{
    AccountAnswer, Device, DeviceCertificate, DeviceId, DeviceList, Fetched, ListStep, Storage,
};

/// The time tests pass when it does not matter, in milliseconds.
pub const NOW: u64 = 1_800_000_000_000;

#[derive(Clone, Default)]
struct Entry {
    identity_key: Option<[u8; 32]>,
    list: Option<Vec<u8>>,
    certificates: BTreeMap<DeviceId, Vec<u8>>,
}

/// What an honest server keeps about accounts: each one's identity key,
/// the device certificates published, and the newest device list.
#[derive(Clone, Default)]
pub struct Directory {
    accounts: BTreeMap<String, Entry>,
}

impl Directory {
    pub fn new() -> Self {
        Self::default()
    }

    /// Publishes a device's certificate, as a device does when it uploads
    /// its keys.
    pub fn register<S: Storage>(&mut self, device: &Device<S>) {
        let cert = device.certificate().expect("a certified device");
        self.register_certificate(cert);
    }

    pub fn register_certificate(&mut self, cert: &DeviceCertificate) {
        let entry = self.accounts.entry(cert.account.clone()).or_default();
        entry.identity_key.get_or_insert(cert.identity_key);
        entry.certificates.insert(cert.device_id, cert.to_bytes());
    }

    /// Deletes a device on the server.
    pub fn delete(&mut self, account: &str, device: DeviceId) {
        if let Some(e) = self.accounts.get_mut(account) {
            e.certificates.remove(&device);
        }
    }

    /// The account's newest list, as the server keeps it.
    pub fn list(&self, account: &str) -> Option<Vec<u8>> {
        self.accounts.get(account)?.list.clone()
    }

    /// Stores a list if its counter is above the one kept, as the server
    /// does. Returns whether it took it.
    pub fn offer_list(&mut self, account: &str, list: &[u8]) -> bool {
        let counter = DeviceList::from_bytes(list).expect("a list").counter;
        let entry = self.accounts.entry(account.to_owned()).or_default();
        let kept = entry
            .list
            .as_deref()
            .map_or(0, |l| DeviceList::from_bytes(l).expect("a list").counter);
        if counter <= kept {
            return false;
        }
        entry.list = Some(list.to_vec());
        true
    }

    /// The account's directory entry: identity key, list and certificates.
    pub fn entry(&self, account: &str) -> Fetched {
        let e = self.accounts.get(account)?;
        Some(AccountAnswer {
            identity_key: e.identity_key.map(|k| k.to_vec()),
            device_list: e.list.clone(),
            key_packages: Vec::new(),
            certificates: e.certificates.values().cloned().collect(),
        })
    }

    /// A claim: the entry with these key packages, and no certificates.
    pub fn claim(&self, account: &str, key_packages: Vec<Vec<u8>>) -> Fetched {
        let mut answer = self.entry(account)?;
        answer.key_packages = key_packages;
        answer.certificates.clear();
        Some(answer)
    }

    /// Has `signer` bring its account's list up to date, as a client does:
    /// sign the next list, upload it, and check what the server keeps.
    /// Returns what `next_device_list` answered first.
    pub fn publish<S: Storage>(&mut self, signer: &mut Device<S>, now_ms: u64) -> ListStep {
        let account = signer.account().to_owned();
        let first = signer
            .next_device_list(&self.entry(&account), now_ms)
            .expect("next device list");
        if let ListStep::Publish { list, .. } = &first {
            assert!(self.offer_list(&account, list), "the server took the list");
            let again = signer
                .next_device_list(&self.entry(&account), now_ms)
                .expect("check the published list");
            assert_eq!(again, ListStep::Current, "the published list is current");
        }
        first
    }
}

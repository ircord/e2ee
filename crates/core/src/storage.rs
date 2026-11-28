//! Where a device keeps its state between runs.
//!
//! The core hands the host one opaque blob after every operation that changes
//! state, and reads it back when a device is opened. The blob holds secret
//! keys: the host keeps it where only this app can read it (the OS keychain
//! or an encrypted database natively, IndexedDB in a browser).

/// A place to keep one device's state.
///
/// `save` must replace the previous blob atomically: after a crash, `load`
/// returns either the old blob or the new one, never a mix. The core calls
/// `save` before it returns the result of an operation, so a host that also
/// stores decrypted messages should write them right after the call returns.
///
/// The blob must be durable before the host transmits anything the same
/// operation returned (a tag value, a commit, a Welcome): a crash that brings
/// back an older blob would reuse spent message keys and can fork the group.
/// A host with asynchronous storage keeps the blob in `save` and finishes
/// the write before it sends.
pub trait Storage {
    fn load(&self) -> Result<Option<Vec<u8>>, String>;
    fn save(&mut self, state: &[u8]) -> Result<(), String>;
}

/// Keeps the state in memory only. For tests, and for hosts that persist the
/// blob themselves through `Device::export_state`.
#[derive(Clone, Debug, Default)]
pub struct MemoryStorage {
    state: Option<Vec<u8>>,
}

impl MemoryStorage {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_state(state: Vec<u8>) -> Self {
        Self { state: Some(state) }
    }

    pub fn state(&self) -> Option<&[u8]> {
        self.state.as_deref()
    }
}

impl Storage for MemoryStorage {
    fn load(&self) -> Result<Option<Vec<u8>>, String> {
        Ok(self.state.clone())
    }

    fn save(&mut self, state: &[u8]) -> Result<(), String> {
        self.state = Some(state.to_vec());
        Ok(())
    }
}

impl<S: Storage + ?Sized> Storage for Box<S> {
    fn load(&self) -> Result<Option<Vec<u8>>, String> {
        (**self).load()
    }

    fn save(&mut self, state: &[u8]) -> Result<(), String> {
        (**self).save(state)
    }
}

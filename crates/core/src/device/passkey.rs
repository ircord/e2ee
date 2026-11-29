//! The identity key on more than one device: adding a device with a
//! passkey, handing the identity key over with a code approval, and the
//! account record (`docs/wire.md` sections 3.2 and 12).

use super::*;
use crate::passkey::{
    AccountRecord, AuthenticatedUnlock, MAX_RECORD_COUNTER, PasskeyUnlock, PasskeyWrap,
    open_identity, open_record, seal_identity,
};

fn check_handoff_wrap(wrap: &[u8], unlock: &PasskeyUnlock) -> Result<()> {
    if PasskeyWrap::from_bytes(wrap)?.credential_id != unlock.credential_id {
        return Err(Error::Passkey(
            "the wrap is of another passkey than the hand-off",
        ));
    }
    Ok(())
}

/// An account record, opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordOpened {
    pub counter: u64,
    /// The record's JSON object (`docs/wire.md` 12.4).
    pub json: String,
    /// The record's `deviceList` is behind the newest list of this account
    /// this device checked, or missing: seal the record again.
    pub list_stale: bool,
}

const DEVICE_LIST_FIELD: &str = "deviceList";

/// The `deviceList` of a record's JSON object, decoded: `None` when the
/// field is absent.
fn record_list(map: &serde_json::Map<String, serde_json::Value>) -> Result<Option<Vec<u8>>> {
    use base64::Engine as _;
    let Some(v) = map.get(DEVICE_LIST_FIELD) else {
        return Ok(None);
    };
    let text = v
        .as_str()
        .ok_or_else(|| malformed("account record", "deviceList is not text"))?;
    base64::engine::general_purpose::STANDARD
        .decode(text)
        .map(Some)
        .map_err(|_| malformed("account record", "deviceList is not base64"))
}

fn counter_of(list: &[u8]) -> Option<u64> {
    DeviceList::from_bytes(list).ok().map(|l| l.counter)
}

impl<S: Storage> Device<S> {
    /// Sets up a device from a passkey: opens the passkey's copy of the
    /// identity key with the passkey's PRF output, and certifies the new
    /// device with it. `identity_key` is the key the key directory publishes
    /// for the account; the copy must be of that key. Nothing is saved
    /// unless every check passes.
    pub fn create_from_passkey(
        storage: S,
        account: &str,
        wrap: &[u8],
        prf: &[u8],
        identity_key: [u8; 32],
    ) -> Result<Self> {
        validate_account(account)?;
        let key = DeviceKey::generate()?;
        let state = State {
            format: STATE_FORMAT,
            account: account.to_owned(),
            device_id: DeviceId::random()?,
            device_seed: *key.seed(),
            identity_seed: None,
            certificate: None,
            trust: TrustStore::default(),
            groups: BTreeMap::new(),
            parts: PartBuffer::default(),
            record_counter: 0,
            own: OwnList::new(false),
            mls: Vec::new(),
        };
        let mut device = Self::assemble(storage, state)?;
        device.unlock(wrap, prf, identity_key)?;
        device.persist()?;
        Ok(device)
    }

    /// Sets up a device from a passkey prompt that a browser page handed to
    /// this desktop app (`docs/wire.md` 12.5), as `create_from_passkey`
    /// does. The wrap must be of the hand-off's credential ID.
    pub fn create_from_handoff(
        storage: S,
        account: &str,
        wrap: &[u8],
        unlock: &PasskeyUnlock,
        identity_key: [u8; 32],
    ) -> Result<Self> {
        check_handoff_wrap(wrap, unlock)?;
        Self::create_from_passkey(storage, account, wrap, unlock.prf(), identity_key)
    }

    /// `unlock_with_passkey` with a passkey prompt that a browser page
    /// handed to this desktop app.
    pub fn unlock_with_handoff(
        &mut self,
        wrap: &[u8],
        unlock: &PasskeyUnlock,
        identity_key: [u8; 32],
    ) -> Result<()> {
        check_handoff_wrap(wrap, unlock)?;
        self.unlock_with_passkey(wrap, unlock.prf(), identity_key)
    }

    /// Takes the identity key from a passkey's copy on a device that lacks
    /// it: one waiting for a code approval, which then certifies itself, or
    /// one approved by a device that did not hand the key over. The copy
    /// must be of the identity key this device pinned for its account, or
    /// when it has none, of `identity_key`, the key the directory publishes.
    pub fn unlock_with_passkey(
        &mut self,
        wrap: &[u8],
        prf: &[u8],
        identity_key: [u8; 32],
    ) -> Result<()> {
        self.transact(|d| d.unlock(wrap, prf, identity_key))
    }

    fn unlock(&mut self, wrap: &[u8], prf: &[u8], identity_key: [u8; 32]) -> Result<()> {
        let wrap = PasskeyWrap::from_bytes(wrap)?;
        if wrap.account != self.state.account {
            return Err(Error::Passkey("the passkey's copy is of another account"));
        }
        let expected = self
            .state
            .trust
            .get(&self.state.account)
            .map_or(identity_key, |p| p.identity_key);
        if wrap.identity_key != expected {
            return Err(Error::Passkey(
                "the passkey's copy is of another identity key of this account",
            ));
        }
        let identity = wrap.open(prf)?;
        self.take_identity(identity)
    }

    /// Installs the identity key that a code approval handed over with the
    /// certificate (`docs/wire.md` 3.2.1), sealed to this device's key by
    /// `seal_identity_for`. It must be the key that signed this device's
    /// certificate, so install the certificate first.
    pub fn install_identity(&mut self, sealed: &[u8]) -> Result<()> {
        let identity_key = self.own_certificate()?.identity_key;
        let identity = open_identity(&self.key, &identity_key, sealed)?;
        self.transact(|d| d.take_identity(identity))
    }

    /// Makes `identity` this device's identity key: certifies the device
    /// with it if it has no certificate yet. Runs inside a transaction or
    /// before the first save.
    fn take_identity(&mut self, identity: AccountIdentity) -> Result<()> {
        let identity_key = identity.public_key();
        if let Some(held) = &self.identity {
            return if held.public_key() == identity_key {
                Ok(())
            } else {
                Err(Error::State("this device holds another identity key"))
            };
        }
        match &self.certificate {
            Some(cert) if cert.identity_key != identity_key => {
                return Err(Error::Passkey(
                    "the identity key did not sign this device's certificate",
                ));
            }
            Some(_) => {}
            None => {
                let account = self.state.account.clone();
                self.state.trust.check(&account, &identity_key)?;
                let cert = DeviceCertificate::sign(
                    &identity,
                    &account,
                    self.state.device_id,
                    self.key.public_key(),
                );
                self.state.trust.pin_new(&account, identity_key);
                self.state.certificate = Some(cert.to_bytes());
                self.certificate = Some(cert);
            }
        }
        self.state.identity_seed = Some(*identity.seed());
        self.identity = Some(identity);
        Ok(())
    }

    pub(super) fn held_identity(&self) -> Result<&AccountIdentity> {
        self.identity
            .as_ref()
            .ok_or(Error::State("this device does not hold the identity key"))
    }

    /// Seals the identity key to the device that made `request`, for the
    /// code approval's handover (`docs/wire.md` 3.2.1): only that device can
    /// open it, so recording the approval and later guessing its code yields
    /// nothing. Checks the request as `certify_device` does. Needs the
    /// identity key.
    pub fn seal_identity_for(&self, request: &[u8]) -> Result<Vec<u8>> {
        let identity = self.held_identity()?;
        let request = CertificateRequest::from_bytes(request)?;
        if request.account != self.state.account {
            return Err(Error::InvalidCertificate("request is for another account"));
        }
        seal_identity(identity, &request.device_key)
    }

    /// Seals the identity key under a passkey's PRF output, for the server
    /// to store. `credential_id` is the passkey's WebAuthn credential ID.
    /// Needs the identity key. Changes nothing on this device.
    pub fn seal_passkey_wrap(&self, credential_id: &[u8], prf: &[u8]) -> Result<Vec<u8>> {
        let identity = self.held_identity()?;
        Ok(PasskeyWrap::seal(identity, &self.state.account, credential_id, prf)?.to_bytes())
    }

    /// Seals the identity key under the PRF output of a passkey prompt that
    /// a browser page handed to this desktop app with the hand-off secret
    /// the app expected (`HandoffKey::open_with_secret`, `docs/wire.md`
    /// 12.5.1), for the server to store as the wrap of `unlock.credential_id`.
    /// A hand-off without a secret cannot seal a wrap. Needs the identity
    /// key; on error nothing changes.
    pub fn seal_passkey_wrap_from_handoff(
        &mut self,
        unlock: &AuthenticatedUnlock,
    ) -> Result<Vec<u8>> {
        self.transact(|d| d.seal_passkey_wrap(&unlock.credential_id, unlock.prf()))
    }

    /// Seals the account record's JSON object with a counter one above the
    /// highest this device has opened. Changes nothing on this device: it
    /// remembers a counter only from a record it opens, so open the record
    /// the server keeps once it accepted this one. Needs the identity key.
    ///
    /// The core sets the record's `deviceList` to the newest list of this
    /// account it checked, unless the JSON carries a newer one, so that a
    /// device added with the passkey starts from it (`docs/wire.md` 12.4).
    pub fn seal_account_record(&self, json: &str) -> Result<Vec<u8>> {
        let identity = self.held_identity()?;
        let counter = self.state.record_counter + 1;
        if counter > MAX_RECORD_COUNTER {
            return Err(Error::State("the account record counter is exhausted"));
        }
        let json = self.with_own_list(json)?;
        let nonce = crate::codec::random()?;
        Ok(
            AccountRecord::seal_with(identity, &self.state.account, counter, &json, nonce)?
                .to_bytes(),
        )
    }

    /// The record's JSON with this device's newest own list in it.
    fn with_own_list(&self, json: &str) -> Result<String> {
        use base64::Engine as _;
        let Some(own) = &self.state.own.list else {
            return Ok(json.to_owned());
        };
        let Ok(mut map) = serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(json)
        else {
            // Not an object: sealing refuses it with the usual error.
            return Ok(json.to_owned());
        };
        let carried = record_list(&map)?.as_deref().and_then(counter_of);
        if carried.is_some_and(|c| Some(c) > counter_of(own)) {
            return Ok(json.to_owned());
        }
        map.insert(
            DEVICE_LIST_FIELD.into(),
            base64::engine::general_purpose::STANDARD.encode(own).into(),
        );
        serde_json::to_string(&map).map_err(|e| malformed("account record", e.to_string()))
    }

    /// Opens this account's record. Refuses one with a counter below the
    /// highest this device has seen, and remembers the counter. Needs the
    /// identity key. Anchors the record's `deviceList` as
    /// `anchor_device_list` does, and refuses a record whose list is not
    /// this account's under its key. `list_stale` says to seal the record
    /// again, with this device's newer list.
    pub fn open_account_record(&mut self, bytes: &[u8]) -> Result<RecordOpened> {
        let identity = self.held_identity()?;
        let (counter, json) = open_record(
            identity,
            &self.state.account,
            self.state.record_counter,
            bytes,
        )?;
        let map: serde_json::Map<String, serde_json::Value> =
            serde_json::from_str(&json).map_err(|e| malformed("account record", e.to_string()))?;
        let carried = record_list(&map)?;
        self.transact(|d| {
            d.state.record_counter = d.state.record_counter.max(counter);
            if let Some(list) = &carried {
                d.anchor(list)?;
            }
            let own = d.state.own.list.as_deref().and_then(counter_of);
            let list_stale = own.is_some() && own > carried.as_deref().and_then(counter_of);
            Ok(RecordOpened {
                counter,
                json,
                list_stale,
            })
        })
    }
}

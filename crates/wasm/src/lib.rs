//! The core for JavaScript, through wasm-bindgen.
//!
//! Bytes cross as `Uint8Array`, group and device ids as lowercase hex, and
//! payloads as their JSON text (see `docs/wire.md`). Every method that fails
//! throws an `Error` whose `code` property names the kind of failure, for
//! example `identity-changed` or `sender-mismatch`. The state blob is handed
//! to the `StateStore` the page provides after every change.
//!
//! What a server returned about an account goes in as an `AccountAnswer`
//! object, as it arrived: the core decides which devices may be added,
//! removed or signed (`admit`).

use ircord_e2ee::{
    Accepted, AccountAnswer, Added, Admin, Admission, Commit, CommitApplied, Conversation, Device,
    DeviceId, DeviceRef, Error, Fetched, GroupIdBytes, GroupSettings, Held, IdentityChange,
    ListState, ListStep, Payload, Received, Role, Storage, Trust, Work,
};
use js_sys::{Array, Object, Reflect, Uint8Array};
use wasm_bindgen::prelude::*;

#[wasm_bindgen(typescript_custom_section)]
const STATE_STORE: &str = r#"
/** Where the page keeps one device's state blob. `save` receives a fresh
 * copy it may keep, and must replace the previous blob atomically. The blob
 * holds secret keys and the message ratchets: the write must be durable
 * before the page sends any line or commit that the same call returned, or a
 * restart can reuse spent keys and fork the group. With an asynchronous
 * store such as IndexedDB, keep `save` cheap (remember the blob) and await
 * the write before transmitting. */
export interface StateStore {
  load(): Uint8Array | null | undefined;
  save(state: Uint8Array): void;
}

/** What a server returned about one account, as it arrived: a key
 * directory entry or a key package claim. `null` or `undefined` in its
 * place means the server did not answer. The server's device labels are
 * not passed: each device is the one its own certificate names. */
export interface AccountAnswer {
  identityKey?: Uint8Array | null;
  deviceList?: Uint8Array | null;
  keyPackages?: Uint8Array[];
  /** This account only: the device certificates its directory shows. */
  certificates?: Uint8Array[];
}
"#;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(typescript_type = "StateStore")]
    pub type StateStore;

    #[wasm_bindgen(method, catch)]
    fn load(this: &StateStore) -> Result<JsValue, JsValue>;

    // Takes a Uint8Array rather than &[u8]: a slice would reach JS as a
    // view into wasm memory, which goes stale when that memory grows.
    #[wasm_bindgen(method, catch)]
    fn save(this: &StateStore, state: Uint8Array) -> Result<(), JsValue>;
}

struct JsStorage(StateStore);

fn describe(v: &JsValue) -> String {
    v.as_string()
        .or_else(|| {
            v.dyn_ref::<js_sys::Error>()
                .map(|e| String::from(e.message()))
        })
        .unwrap_or_else(|| format!("{v:?}"))
}

impl Storage for JsStorage {
    fn load(&self) -> Result<Option<Vec<u8>>, String> {
        let v = self.0.load().map_err(|e| describe(&e))?;
        if v.is_null() || v.is_undefined() {
            return Ok(None);
        }
        let bytes = v
            .dyn_into::<Uint8Array>()
            .map_err(|_| "load() must return a Uint8Array".to_string())?;
        Ok(Some(bytes.to_vec()))
    }

    fn save(&mut self, state: &[u8]) -> Result<(), String> {
        self.0
            .save(Uint8Array::from(state))
            .map_err(|e| describe(&e))
    }
}

fn js_error(code: &str, message: &str) -> JsValue {
    let err = js_sys::Error::new(message);
    let _ = Reflect::set(&err, &"code".into(), &code.into());
    err.into()
}

fn to_js(e: Error) -> JsValue {
    let code = match &e {
        Error::Malformed { .. } => "malformed",
        Error::TooLarge { .. } => "too-large",
        Error::InvalidCertificate(_) => "invalid-certificate",
        Error::IdentityChanged { .. } => "identity-changed",
        Error::SenderMismatch { .. } => "sender-mismatch",
        Error::Membership(_) => "membership",
        Error::NeedsUpdate { .. } => "needs-update",
        Error::NotAdmin(_) => "not-admin",
        Error::Passkey(_) => "passkey",
        Error::State(_) => "state",
        Error::UnknownGroup => "unknown-group",
        Error::Mls(_) => "mls",
        Error::Storage(_) => "storage",
        Error::Random => "random",
        Error::NotAdmitted(_) => "not-admitted",
        _ => "error",
    };
    let err = js_error(code, &e.to_string());
    if let Error::NotAdmitted(admissions) = &e {
        let _ = Reflect::set(&err, &"admissions".into(), &admission_list(admissions));
    }
    if let Error::IdentityChanged {
        account,
        pinned,
        presented,
    } = &e
    {
        let _ = Reflect::set(&err, &"account".into(), &account.into());
        let _ = Reflect::set(&err, &"pinned".into(), &bytes(pinned));
        let _ = Reflect::set(&err, &"presented".into(), &bytes(presented));
    }
    err
}

fn bytes(b: &[u8]) -> JsValue {
    Uint8Array::from(b).into()
}

fn opt_bytes(b: Option<&[u8]>) -> JsValue {
    b.map(bytes).unwrap_or(JsValue::UNDEFINED)
}

struct Obj(Object);

impl Obj {
    fn new() -> Self {
        Self(Object::new())
    }

    fn set(self, key: &str, value: impl Into<JsValue>) -> Self {
        let _ = Reflect::set(&self.0, &key.into(), &value.into());
        self
    }

    fn done(self) -> JsValue {
        self.0.into()
    }
}

fn device_ref(r: &DeviceRef) -> JsValue {
    Obj::new()
        .set("account", r.account.as_str())
        .set("deviceId", r.device_id.to_hex())
        .done()
}

fn device_refs(rs: &[DeviceRef]) -> JsValue {
    rs.iter().map(device_ref).collect::<Array>().into()
}

fn byte_list(list: &Array) -> Result<Vec<Vec<u8>>, JsValue> {
    list.iter()
        .map(|v| {
            v.dyn_into::<Uint8Array>()
                .map(|a| a.to_vec())
                .map_err(|_| js_error("malformed", "expected an array of Uint8Array"))
        })
        .collect()
}

fn commit(c: &Commit) -> JsValue {
    Obj::new()
        .set("groupId", c.group_id.to_hex())
        .set("epoch", c.epoch as f64)
        .set("commit", bytes(&c.commit))
        .set("welcome", opt_bytes(c.welcome.as_deref()))
        .set("groupInfo", opt_bytes(c.group_info.as_deref()))
        .done()
}

fn identity_change(c: &IdentityChange) -> JsValue {
    Obj::new()
        .set("account", c.account.as_str())
        .set("pinned", bytes(&c.pinned))
        .set("presented", bytes(&c.presented))
        .done()
}

fn identity_changes(cs: &[IdentityChange]) -> JsValue {
    cs.iter().map(identity_change).collect::<Array>().into()
}

fn admin(a: &Admin) -> JsValue {
    Obj::new()
        .set("account", a.account.as_str())
        .set("identityKey", bytes(&a.identity_key))
        .done()
}

fn settings(s: &GroupSettings) -> JsValue {
    Obj::new()
        .set("title", s.title.as_str())
        .set("creator", admin(&s.creator))
        .set("admins", s.admins.iter().map(admin).collect::<Array>())
        .done()
}

fn applied(c: &CommitApplied) -> JsValue {
    Obj::new()
        .set("groupId", c.group_id.to_hex())
        .set("epoch", c.epoch as f64)
        .set("committer", device_ref(&c.committer))
        .set("added", device_refs(&c.added))
        .set("removed", device_refs(&c.removed))
        .set("removedSelf", c.removed_self)
        .set("identityChanges", identity_changes(&c.identity_changes))
        .set(
            "settings",
            c.settings
                .as_ref()
                .map(settings)
                .unwrap_or(JsValue::UNDEFINED),
        )
        .done()
}

fn key32(what: &str, b: &[u8]) -> Result<[u8; 32], JsValue> {
    b.try_into()
        .map_err(|_| js_error("malformed", &format!("{what} must be 32 bytes")))
}

fn group_id(s: &str) -> Result<GroupIdBytes, JsValue> {
    GroupIdBytes::from_hex(s).map_err(to_js)
}

fn strings(list: &Array) -> Result<Vec<String>, JsValue> {
    list.iter()
        .map(|v| {
            v.as_string()
                .ok_or_else(|| js_error("malformed", "expected an array of strings"))
        })
        .collect()
}

fn ms(now_ms: f64) -> Result<u64, JsValue> {
    if now_ms.is_finite() && now_ms >= 0.0 {
        Ok(now_ms as u64)
    } else {
        Err(js_error(
            "malformed",
            "nowMs must be a time in milliseconds",
        ))
    }
}

/// An `AccountAnswer` object, or `null`/`undefined` for no answer.
fn answer(v: &JsValue) -> Result<Fetched, JsValue> {
    if v.is_null() || v.is_undefined() {
        return Ok(None);
    }
    if !v.is_object() {
        return Err(js_error("malformed", "an answer is an object or null"));
    }
    let get = |k: &str| Reflect::get(v, &k.into()).unwrap_or(JsValue::UNDEFINED);
    let one = |k: &str| -> Result<Option<Vec<u8>>, JsValue> {
        let x = get(k);
        if x.is_null() || x.is_undefined() {
            return Ok(None);
        }
        x.dyn_into::<Uint8Array>()
            .map(|a| Some(a.to_vec()))
            .map_err(|_| js_error("malformed", &format!("{k} must be a Uint8Array")))
    };
    let many = |k: &str| -> Result<Vec<Vec<u8>>, JsValue> {
        let x = get(k);
        if x.is_null() || x.is_undefined() {
            return Ok(Vec::new());
        }
        byte_list(
            &x.dyn_into::<Array>()
                .map_err(|_| js_error("malformed", &format!("{k} must be an array")))?,
        )
    };
    Ok(Some(AccountAnswer {
        identity_key: one("identityKey")?,
        device_list: one("deviceList")?,
        key_packages: many("keyPackages")?,
        certificates: many("certificates")?,
    }))
}

/// `[{ account, answer }]`.
fn answers(list: &Array) -> Result<Vec<(String, Fetched)>, JsValue> {
    list.iter()
        .map(|item| {
            let account = Reflect::get(&item, &"account".into())
                .ok()
                .and_then(|v| v.as_string())
                .ok_or_else(|| js_error("malformed", "expected [{ account, answer }]"))?;
            let a = Reflect::get(&item, &"answer".into()).unwrap_or(JsValue::UNDEFINED);
            Ok((account, answer(&a)?))
        })
        .collect()
}

fn ids(ids: &[DeviceId]) -> JsValue {
    ids.iter()
        .map(|d| JsValue::from(d.to_hex()))
        .collect::<Array>()
        .into()
}

fn list_state(state: &ListState) -> JsValue {
    match state {
        ListState::Checked { counter } => Obj::new()
            .set("state", "checked")
            .set("counter", *counter as f64),
        ListState::NeverPublished => Obj::new().set("state", "never-published"),
        ListState::Refused(r) => Obj::new().set("state", "refused").set("reason", r.as_str()),
    }
    .done()
}

fn held(h: &Held) -> JsValue {
    Obj::new()
        .set(
            "device",
            h.device
                .as_ref()
                .map(device_ref)
                .unwrap_or(JsValue::UNDEFINED),
        )
        .set("why", h.why.as_str())
        .done()
}

fn work(w: &Work) -> JsValue {
    let role = match w.role {
        Role::Own => "own",
        Role::Peer => "peer",
        Role::Admin => "admin",
        Role::Member => "member",
    };
    Obj::new()
        .set("groupId", w.group_id.to_hex())
        .set("add", ids(&w.add))
        .set("remove", device_refs(&w.remove))
        .set("role", role)
        .set("addDue", w.add_due)
        .set("removeDue", w.remove_due)
        .done()
}

fn admission(a: &Admission) -> JsValue {
    Obj::new()
        .set("account", a.account.as_str())
        .set("list", list_state(&a.list))
        .set(
            "identityChange",
            a.identity_change
                .as_ref()
                .map(identity_change)
                .unwrap_or(JsValue::UNDEFINED),
        )
        .set("devices", ids(&a.devices))
        .set("ready", ids(&a.ready))
        .set("held", a.held.iter().map(held).collect::<Array>())
        .set("work", a.work.iter().map(work).collect::<Array>())
        .done()
}

fn admission_list(admissions: &[Admission]) -> JsValue {
    admissions.iter().map(admission).collect::<Array>().into()
}

/// A commit, with the devices it adds and the admissions behind it.
fn added(a: &Added) -> JsValue {
    let out = commit(&a.commit);
    let _ = Reflect::set(&out, &"added".into(), &device_refs(&a.added));
    let _ = Reflect::set(&out, &"admissions".into(), &admission_list(&a.admissions));
    out
}

/// One device: its keys, trust store and groups.
#[wasm_bindgen]
pub struct E2eeDevice {
    inner: Device<JsStorage>,
}

#[wasm_bindgen]
impl E2eeDevice {
    /// The first device of an account: makes a new identity key.
    #[wasm_bindgen(js_name = createAccount)]
    pub fn create_account(store: StateStore, account: &str) -> Result<E2eeDevice, JsValue> {
        Device::create_account(JsStorage(store), account)
            .map(|inner| Self { inner })
            .map_err(to_js)
    }

    /// A further device of an account, waiting for a certificate.
    #[wasm_bindgen(js_name = createDevice)]
    pub fn create_device(store: StateStore, account: &str) -> Result<E2eeDevice, JsValue> {
        Device::create_device(JsStorage(store), account)
            .map(|inner| Self { inner })
            .map_err(to_js)
    }

    /// A further device of an account, added with a passkey: opens the
    /// passkey's copy of the identity key (`wrap`) with the passkey's PRF
    /// output, and certifies itself. `identityKey` is the key the directory
    /// publishes for the account. Nothing is saved unless it succeeds.
    #[wasm_bindgen(js_name = createFromPasskey)]
    pub fn create_from_passkey(
        store: StateStore,
        account: &str,
        wrap: &[u8],
        prf: &[u8],
        identity_key: &[u8],
    ) -> Result<E2eeDevice, JsValue> {
        let identity_key = key32("identity key", identity_key)?;
        Device::create_from_passkey(JsStorage(store), account, wrap, prf, identity_key)
            .map(|inner| Self { inner })
            .map_err(to_js)
    }

    /// `createFromPasskey` with a passkey prompt that a browser page handed
    /// to this app (`E2eeHandoffKey.open`). The wrap must be of its passkey.
    #[wasm_bindgen(js_name = createFromHandoff)]
    pub fn create_from_handoff(
        store: StateStore,
        account: &str,
        wrap: &[u8],
        unlock: &E2eePasskeyUnlock,
        identity_key: &[u8],
    ) -> Result<E2eeDevice, JsValue> {
        let identity_key = key32("identity key", identity_key)?;
        Device::create_from_handoff(JsStorage(store), account, wrap, &unlock.inner, identity_key)
            .map(|inner| Self { inner })
            .map_err(to_js)
    }

    /// Opens the device whose state `store.load()` returns.
    pub fn open(store: StateStore) -> Result<E2eeDevice, JsValue> {
        Device::open(JsStorage(store))
            .map(|inner| Self { inner })
            .map_err(to_js)
    }

    #[wasm_bindgen(getter)]
    pub fn account(&self) -> String {
        self.inner.account().to_owned()
    }

    #[wasm_bindgen(getter, js_name = deviceId)]
    pub fn device_id(&self) -> String {
        self.inner.device_id().to_hex()
    }

    #[wasm_bindgen(getter, js_name = deviceKey)]
    pub fn device_key(&self) -> Vec<u8> {
        self.inner.device_key().to_vec()
    }

    #[wasm_bindgen(getter, js_name = identityKey)]
    pub fn identity_key(&self) -> Option<Vec<u8>> {
        self.inner.identity_key().map(|k| k.to_vec())
    }

    #[wasm_bindgen(getter, js_name = holdsIdentity)]
    pub fn holds_identity(&self) -> bool {
        self.inner.holds_identity()
    }

    #[wasm_bindgen(getter)]
    pub fn certificate(&self) -> Option<Vec<u8>> {
        self.inner.certificate().map(|c| c.to_bytes())
    }

    /// The state blob as last saved.
    #[wasm_bindgen(js_name = exportState)]
    pub fn export_state(&self) -> Vec<u8> {
        self.inner.export_state().to_vec()
    }

    #[wasm_bindgen(js_name = setTagBudget)]
    pub fn set_tag_budget(&mut self, chars: usize) -> Result<(), JsValue> {
        self.inner.set_tag_budget(chars).map_err(to_js)
    }

    #[wasm_bindgen(js_name = certificateRequest)]
    pub fn certificate_request(&self) -> Result<Vec<u8>, JsValue> {
        self.inner
            .certificate_request()
            .map(|r| r.to_bytes())
            .map_err(to_js)
    }

    /// Certifies another device of this account, and remembers it for the
    /// lists this device signs during the next day. Needs the identity key.
    #[wasm_bindgen(js_name = certifyDevice)]
    pub fn certify_device(&mut self, request: &[u8], now_ms: f64) -> Result<Vec<u8>, JsValue> {
        self.inner
            .certify_device(request, ms(now_ms)?)
            .map(|c| c.to_bytes())
            .map_err(to_js)
    }

    #[wasm_bindgen(js_name = installCertificate)]
    pub fn install_certificate(&mut self, certificate: &[u8]) -> Result<(), JsValue> {
        self.inner.install_certificate(certificate).map_err(to_js)
    }

    /// Takes the identity key from a passkey's copy, on a device waiting for
    /// a code (it then certifies itself) or one approved without the key.
    #[wasm_bindgen(js_name = unlockWithPasskey)]
    pub fn unlock_with_passkey(
        &mut self,
        wrap: &[u8],
        prf: &[u8],
        identity_key: &[u8],
    ) -> Result<(), JsValue> {
        let identity_key = key32("identity key", identity_key)?;
        self.inner
            .unlock_with_passkey(wrap, prf, identity_key)
            .map_err(to_js)
    }

    /// `unlockWithPasskey` with a passkey prompt that a browser page handed
    /// to this app.
    #[wasm_bindgen(js_name = unlockWithHandoff)]
    pub fn unlock_with_handoff(
        &mut self,
        wrap: &[u8],
        unlock: &E2eePasskeyUnlock,
        identity_key: &[u8],
    ) -> Result<(), JsValue> {
        let identity_key = key32("identity key", identity_key)?;
        self.inner
            .unlock_with_handoff(wrap, &unlock.inner, identity_key)
            .map_err(to_js)
    }

    /// Installs the identity key that a code approval handed over (the
    /// handover's `identity`), after the certificate.
    #[wasm_bindgen(js_name = installIdentity)]
    pub fn install_identity(&mut self, sealed: &[u8]) -> Result<(), JsValue> {
        self.inner.install_identity(sealed).map_err(to_js)
    }

    /// Seals the identity key to the device that made a certificate
    /// request, for a code approval's handover. Needs the identity key.
    #[wasm_bindgen(js_name = sealIdentityFor)]
    pub fn seal_identity_for(&self, request: &[u8]) -> Result<Vec<u8>, JsValue> {
        self.inner.seal_identity_for(request).map_err(to_js)
    }

    /// Seals the identity key under a passkey's PRF output for the server.
    #[wasm_bindgen(js_name = sealPasskeyWrap)]
    pub fn seal_passkey_wrap(&self, credential_id: &[u8], prf: &[u8]) -> Result<Vec<u8>, JsValue> {
        self.inner
            .seal_passkey_wrap(credential_id, prf)
            .map_err(to_js)
    }

    /// Seals the identity key under the output of a passkey prompt that a
    /// page handed to this app with the hand-off secret it expected
    /// (`E2eeHandoffKey.openWithSecret`), as the wrap of its passkey. Needs
    /// the identity key. Changes nothing.
    #[wasm_bindgen(js_name = sealPasskeyWrapFromHandoff)]
    pub fn seal_passkey_wrap_from_handoff(
        &self,
        unlock: &E2eeAuthenticatedUnlock,
    ) -> Result<Vec<u8>, JsValue> {
        self.inner
            .seal_passkey_wrap_from_handoff(&unlock.inner)
            .map_err(to_js)
    }

    /// Seals the account record's JSON text, with the next counter. Changes
    /// nothing: open the record the server keeps once it accepted this one.
    #[wasm_bindgen(js_name = sealAccountRecord)]
    pub fn seal_account_record(&self, json: &str) -> Result<Vec<u8>, JsValue> {
        self.inner.seal_account_record(json).map_err(to_js)
    }

    /// Opens the account record, and anchors the list it carries. Returns
    /// `{ counter, json, listStale }`; seal the record again when
    /// `listStale` is set.
    #[wasm_bindgen(js_name = openAccountRecord)]
    pub fn open_account_record(&mut self, record: &[u8]) -> Result<JsValue, JsValue> {
        let r = self.inner.open_account_record(record).map_err(to_js)?;
        Ok(Obj::new()
            .set("counter", r.counter as f64)
            .set("json", r.json.as_str())
            .set("listStale", r.list_stale)
            .done())
    }

    /// `count` single-use key packages, as an array of `Uint8Array`.
    #[wasm_bindgen(js_name = keyPackages)]
    pub fn key_packages(&mut self, count: usize) -> Result<Array, JsValue> {
        let kps = self.inner.key_packages(count).map_err(to_js)?;
        Ok(kps.iter().map(|k| bytes(k)).collect())
    }

    #[wasm_bindgen(js_name = lastResortKeyPackage)]
    pub fn last_resort_key_package(&mut self) -> Result<Vec<u8>, JsValue> {
        self.inner.last_resort_key_package().map_err(to_js)
    }

    /// Pins a key from the key directory on first use. Returns `first-seen`,
    /// `pinned` or `verified`; throws `identity-changed` on a mismatch.
    #[wasm_bindgen(js_name = pinIdentity)]
    pub fn pin_identity(&mut self, account: &str, identity_key: &[u8]) -> Result<String, JsValue> {
        let key: [u8; 32] = identity_key
            .try_into()
            .map_err(|_| js_error("malformed", "an identity key has 32 bytes"))?;
        Ok(
            match self.inner.pin_identity(account, key).map_err(to_js)? {
                Trust::FirstSeen => "first-seen",
                Trust::Pinned { verified: false } => "pinned",
                Trust::Pinned { verified: true } => "verified",
            }
            .into(),
        )
    }

    /// Re-pins `account` after a reset. Returns the ids of the direct
    /// messages it forgot, which a new group replaces.
    #[wasm_bindgen(js_name = acceptIdentityChange)]
    pub fn accept_identity_change(
        &mut self,
        account: &str,
        identity_key: &[u8],
    ) -> Result<Array, JsValue> {
        let key: [u8; 32] = identity_key
            .try_into()
            .map_err(|_| js_error("malformed", "an identity key has 32 bytes"))?;
        let forgotten = self
            .inner
            .accept_identity_change(account, key)
            .map_err(to_js)?;
        Ok(forgotten
            .iter()
            .map(|g| JsValue::from(g.to_hex()))
            .collect())
    }

    #[wasm_bindgen(js_name = setVerified)]
    pub fn set_verified(&mut self, account: &str, verified: bool) -> Result<(), JsValue> {
        self.inner.set_verified(account, verified).map_err(to_js)
    }

    /// `{ identityKey, verified }` for a pinned account, or `undefined`.
    pub fn pin(&self, account: &str) -> JsValue {
        match self.inner.trust().get(account) {
            Some(pin) => Obj::new()
                .set("identityKey", bytes(&pin.identity_key))
                .set("verified", pin.verified)
                .done(),
            None => JsValue::UNDEFINED,
        }
    }

    /// `{ digits, qr }` for verifying `peer`.
    #[wasm_bindgen(js_name = securityCode)]
    pub fn security_code(&self, peer: &str) -> Result<JsValue, JsValue> {
        let code = self.inner.security_code(peer).map_err(to_js)?;
        Ok(Obj::new()
            .set("digits", code.digits())
            .set("qr", code.qr_payload())
            .done())
    }

    /// Which devices of `account` may be in this device's conversations,
    /// from the server's `answer` about it. Records a list that checks.
    /// Returns `{ account, list: { state, counter?, reason? },
    /// identityChange?, devices, ready, held: [{ device?, why }], work:
    /// [{ groupId, add, remove, role, addDue, removeDue }] }`; for each due
    /// `work` item, claim and call `addDevices`, or call `removeUnlisted`.
    pub fn admit(
        &mut self,
        account: &str,
        answer: JsValue,
        now_ms: f64,
    ) -> Result<JsValue, JsValue> {
        let a = self::answer(&answer)?;
        Ok(admission(
            &self.inner.admit(account, &a, ms(now_ms)?).map_err(to_js)?,
        ))
    }

    /// Starts a DM from the server's answers about the peer and about this
    /// account. Throws `not-admitted` (with `admissions`) when no device of
    /// the peer may be added. Returns `{ groupId, peer, commit, welcome,
    /// groupInfo, added, admissions }`.
    #[wasm_bindgen(js_name = startDm)]
    pub fn start_dm(
        &mut self,
        peer: &str,
        theirs: JsValue,
        own: JsValue,
        now_ms: f64,
    ) -> Result<JsValue, JsValue> {
        let s = self
            .inner
            .start_dm(peer, &answer(&theirs)?, &answer(&own)?, ms(now_ms)?)
            .map_err(to_js)?;
        Ok(Obj::new()
            .set("groupId", s.group_id.to_hex())
            .set("peer", s.peer.as_str())
            .set("commit", bytes(&s.commit))
            .set("welcome", bytes(&s.welcome))
            .set("groupInfo", opt_bytes(s.group_info.as_deref()))
            .set("added", device_refs(&s.added))
            .set("admissions", admission_list(&s.admissions))
            .done())
    }

    #[wasm_bindgen(js_name = joinDm)]
    pub fn join_dm(&mut self, welcome: &[u8]) -> Result<JsValue, JsValue> {
        let j = self.inner.join_dm(welcome).map_err(to_js)?;
        Ok(Obj::new()
            .set("groupId", j.group_id.to_hex())
            .set("peer", j.peer.as_str())
            .set("members", device_refs(&j.members))
            .done())
    }

    /// `[{ groupId, peer }]`.
    pub fn groups(&self) -> Array {
        self.inner
            .groups()
            .iter()
            .map(|(id, peer)| {
                Obj::new()
                    .set("groupId", id.to_hex())
                    .set("peer", peer.as_str())
                    .done()
            })
            .collect()
    }

    pub fn members(&self, group_id: &str) -> Result<JsValue, JsValue> {
        let g = GroupIdBytes::from_hex(group_id).map_err(to_js)?;
        Ok(device_refs(&self.inner.members(&g).map_err(to_js)?))
    }

    pub fn epoch(&self, group_id: &str) -> Result<f64, JsValue> {
        let g = GroupIdBytes::from_hex(group_id).map_err(to_js)?;
        self.inner.epoch(&g).map(|e| e as f64).map_err(to_js)
    }

    #[wasm_bindgen(js_name = isActive)]
    pub fn is_active(&self, group_id: &str) -> Result<bool, JsValue> {
        let g = GroupIdBytes::from_hex(group_id).map_err(to_js)?;
        self.inner.is_active(&g).map_err(to_js)
    }

    #[wasm_bindgen(js_name = forgetGroup)]
    pub fn forget_group(&mut self, group_id: &str) -> Result<(), JsValue> {
        let g = GroupIdBytes::from_hex(group_id).map_err(to_js)?;
        self.inner.forget_group(&g).map_err(to_js)
    }

    /// Encrypts a payload given as JSON. Returns the tag values, one per line.
    pub fn encrypt(&mut self, group_id: &str, payload_json: &str) -> Result<Array, JsValue> {
        let g = GroupIdBytes::from_hex(group_id).map_err(to_js)?;
        let payload = Payload::from_json(payload_json.as_bytes()).map_err(to_js)?;
        let tags = self.inner.encrypt(&g, &payload).map_err(to_js)?;
        Ok(tags.into_iter().map(JsValue::from).collect())
    }

    /// Encrypts plain text with a new message id. Returns `{ id, tags }`.
    #[wasm_bindgen(js_name = encryptText)]
    pub fn encrypt_text(&mut self, group_id: &str, text: &str) -> Result<JsValue, JsValue> {
        let g = GroupIdBytes::from_hex(group_id).map_err(to_js)?;
        let payload = Payload::text(text).map_err(to_js)?;
        let tags = self.inner.encrypt(&g, &payload).map_err(to_js)?;
        Ok(Obj::new()
            .set("id", payload.id.to_hex())
            .set(
                "tags",
                tags.into_iter().map(JsValue::from).collect::<Array>(),
            )
            .done())
    }

    /// Decrypts one `+ircord/e2ee` tag value. An `own` result is not
    /// authenticated and must not change any state on the page. Returns
    /// `{ kind: "message", groupId, sender, payload }` (payload as JSON text),
    /// `{ kind: "partial", groupId, have, of }` or `{ kind: "own", groupId }`.
    pub fn receive(&mut self, tag_value: &str, irc_account: &str) -> Result<JsValue, JsValue> {
        Ok(
            match self.inner.receive(tag_value, irc_account).map_err(to_js)? {
                Received::Message {
                    group_id,
                    sender,
                    payload,
                } => Obj::new()
                    .set("kind", "message")
                    .set("groupId", group_id.to_hex())
                    .set("sender", device_ref(&sender))
                    .set(
                        "payload",
                        String::from_utf8(payload.to_bytes()).unwrap_or_default(),
                    )
                    .done(),
                Received::Partial { group_id, have, of } => Obj::new()
                    .set("kind", "partial")
                    .set("groupId", group_id.to_hex())
                    .set("have", have)
                    .set("of", of)
                    .done(),
                Received::Own { group_id } => Obj::new()
                    .set("kind", "own")
                    .set("groupId", group_id.to_hex())
                    .done(),
            },
        )
    }

    /// Adds devices from the server's answers about their accounts,
    /// `[{ account, answer }]`: every device `admit` lets in that the
    /// conversation lacks. Throws `not-admitted` when there is nothing to
    /// add. Returns the commit with `added` and `admissions`.
    #[wasm_bindgen(js_name = addDevices)]
    pub fn add_devices(
        &mut self,
        group_id: &str,
        answers: &Array,
        now_ms: f64,
    ) -> Result<JsValue, JsValue> {
        let g = GroupIdBytes::from_hex(group_id).map_err(to_js)?;
        let answers = self::answers(answers)?;
        Ok(added(
            &self
                .inner
                .add_devices(&g, &answers, ms(now_ms)?)
                .map_err(to_js)?,
        ))
    }

    /// Removes the devices of `account` that its newest checked list no
    /// longer names.
    #[wasm_bindgen(js_name = removeUnlisted)]
    pub fn remove_unlisted(&mut self, group_id: &str, account: &str) -> Result<JsValue, JsValue> {
        let g = GroupIdBytes::from_hex(group_id).map_err(to_js)?;
        Ok(commit(
            &self.inner.remove_unlisted(&g, account).map_err(to_js)?,
        ))
    }

    #[wasm_bindgen(js_name = selfUpdate)]
    pub fn self_update(&mut self, group_id: &str) -> Result<JsValue, JsValue> {
        let g = GroupIdBytes::from_hex(group_id).map_err(to_js)?;
        Ok(commit(&self.inner.self_update(&g).map_err(to_js)?))
    }

    #[wasm_bindgen(js_name = confirmCommit)]
    pub fn confirm_commit(&mut self, group_id: &str) -> Result<(), JsValue> {
        let g = GroupIdBytes::from_hex(group_id).map_err(to_js)?;
        self.inner.confirm_commit(&g).map_err(to_js)
    }

    #[wasm_bindgen(js_name = discardCommit)]
    pub fn discard_commit(&mut self, group_id: &str) -> Result<(), JsValue> {
        let g = GroupIdBytes::from_hex(group_id).map_err(to_js)?;
        self.inner.discard_commit(&g).map_err(to_js)
    }

    #[wasm_bindgen(js_name = processCommit)]
    pub fn process_commit(&mut self, commit: &[u8]) -> Result<JsValue, JsValue> {
        Ok(applied(&self.inner.process_commit(commit).map_err(to_js)?))
    }

    // ----- groups -----

    /// Every conversation: `[{ kind: "dm", groupId, peer }]` and
    /// `[{ kind: "group", groupId, settings }]`.
    pub fn conversations(&self) -> Result<Array, JsValue> {
        Ok(self
            .inner
            .conversations()
            .map_err(to_js)?
            .iter()
            .map(|c| match c {
                Conversation::Dm { group_id, peer } => Obj::new()
                    .set("kind", "dm")
                    .set("groupId", group_id.to_hex())
                    .set("peer", peer.as_str())
                    .done(),
                Conversation::Group {
                    group_id,
                    settings: s,
                } => Obj::new()
                    .set("kind", "group")
                    .set("groupId", group_id.to_hex())
                    .set("settings", settings(s))
                    .done(),
            })
            .collect())
    }

    /// Starts a group with the people picked, from the server's answer
    /// about each (`[{ account, answer }]`) and about this account. A
    /// person with nothing ready is left out and reported in `admissions`;
    /// throws `not-admitted` when no one is ready. Returns `{ groupId,
    /// settings, members, welcome, added, admissions }`; the Welcome goes
    /// to every added account.
    #[wasm_bindgen(js_name = createGroup)]
    pub fn create_group(
        &mut self,
        title: &str,
        people: &Array,
        own: JsValue,
        now_ms: f64,
    ) -> Result<JsValue, JsValue> {
        let people = answers(people)?;
        let c = self
            .inner
            .create_group(title, &people, &answer(&own)?, ms(now_ms)?)
            .map_err(to_js)?;
        Ok(Obj::new()
            .set("groupId", c.group_id.to_hex())
            .set("settings", settings(&c.settings))
            .set("members", device_refs(&c.members))
            .set("welcome", bytes(&c.welcome))
            .set("added", device_refs(&c.added))
            .set("admissions", admission_list(&c.admissions))
            .done())
    }

    /// Joins a group from a Welcome. Returns `{ groupId, settings, members,
    /// inviter, identityChanges, rejoined }`.
    #[wasm_bindgen(js_name = joinGroup)]
    pub fn join_group(&mut self, welcome: &[u8]) -> Result<JsValue, JsValue> {
        let j = self.inner.join_group(welcome).map_err(to_js)?;
        Ok(Obj::new()
            .set("groupId", j.group_id.to_hex())
            .set("settings", settings(&j.settings))
            .set("members", device_refs(&j.members))
            .set("inviter", device_ref(&j.inviter))
            .set("identityChanges", identity_changes(&j.identity_changes))
            .set("rejoined", j.rejoined)
            .done())
    }

    /// `{ title, creator, admins }` of a group.
    #[wasm_bindgen(js_name = groupSettings)]
    pub fn group_settings(&self, group_id: &str) -> Result<JsValue, JsValue> {
        let g = self::group_id(group_id)?;
        Ok(settings(&self.inner.group_settings(&g).map_err(to_js)?))
    }

    /// The admins present in a group now: `[{ account, identityKey }]`.
    pub fn admins(&self, group_id: &str) -> Result<Array, JsValue> {
        let g = self::group_id(group_id)?;
        Ok(self
            .inner
            .admins(&g)
            .map_err(to_js)?
            .iter()
            .map(admin)
            .collect())
    }

    #[wasm_bindgen(js_name = isGroup)]
    pub fn is_group(&self, group_id: &str) -> Result<bool, JsValue> {
        self.inner
            .is_group(&self::group_id(group_id)?)
            .map_err(to_js)
    }

    #[wasm_bindgen(js_name = epochAuthenticator)]
    pub fn epoch_authenticator(&self, group_id: &str) -> Result<Vec<u8>, JsValue> {
        self.inner
            .epoch_authenticator(&self::group_id(group_id)?)
            .map_err(to_js)
    }

    /// Removes every device of the given accounts. Needs an admin.
    #[wasm_bindgen(js_name = removeAccounts)]
    pub fn remove_accounts(
        &mut self,
        group_id: &str,
        accounts: &Array,
    ) -> Result<JsValue, JsValue> {
        let g = self::group_id(group_id)?;
        let accounts = strings(accounts)?;
        Ok(commit(
            &self.inner.remove_accounts(&g, &accounts).map_err(to_js)?,
        ))
    }

    /// Removes an account's devices and adds the ones `admit` lets in from
    /// the server's answer, in one commit: letting a person who started
    /// fresh back in. Needs an admin, who accepted the identity change.
    #[wasm_bindgen(js_name = letBackIn)]
    pub fn let_back_in(
        &mut self,
        group_id: &str,
        account: &str,
        answer: JsValue,
        now_ms: f64,
    ) -> Result<JsValue, JsValue> {
        let g = self::group_id(group_id)?;
        Ok(added(
            &self
                .inner
                .let_back_in(&g, account, &self::answer(&answer)?, ms(now_ms)?)
                .map_err(to_js)?,
        ))
    }

    #[wasm_bindgen(js_name = setGroupTitle)]
    pub fn set_group_title(&mut self, group_id: &str, title: &str) -> Result<JsValue, JsValue> {
        let g = self::group_id(group_id)?;
        Ok(commit(
            &self.inner.set_group_title(&g, title).map_err(to_js)?,
        ))
    }

    #[wasm_bindgen(js_name = setAdmin)]
    pub fn set_admin(
        &mut self,
        group_id: &str,
        account: &str,
        admin: bool,
    ) -> Result<JsValue, JsValue> {
        let g = self::group_id(group_id)?;
        Ok(commit(
            &self.inner.set_admin(&g, account, admin).map_err(to_js)?,
        ))
    }

    #[wasm_bindgen(js_name = handOver)]
    pub fn hand_over(&mut self, group_id: &str, account: &str) -> Result<JsValue, JsValue> {
        let g = self::group_id(group_id)?;
        Ok(commit(&self.inner.hand_over(&g, account).map_err(to_js)?))
    }

    /// Tries the candidate commits for the current epoch in position order
    /// and applies the first one the core accepts. Returns `{ accepted,
    /// rejected }`: `accepted` is `undefined` or `{ index, own: true, epoch }`
    /// or `{ index, own: false, applied }`; `rejected` is `[{ index, code,
    /// message }]`.
    #[wasm_bindgen(js_name = applyCandidates)]
    pub fn apply_candidates(
        &mut self,
        group_id: &str,
        candidates: &Array,
    ) -> Result<JsValue, JsValue> {
        let g = self::group_id(group_id)?;
        let candidates = byte_list(candidates)?;
        let r = self
            .inner
            .apply_candidates(&g, &candidates)
            .map_err(to_js)?;
        let accepted = match &r.accepted {
            None => JsValue::UNDEFINED,
            Some((i, Accepted::Own { epoch })) => Obj::new()
                .set("index", *i as f64)
                .set("own", true)
                .set("epoch", *epoch as f64)
                .done(),
            Some((i, Accepted::Applied(a))) => Obj::new()
                .set("index", *i as f64)
                .set("own", false)
                .set("applied", applied(a))
                .done(),
        };
        let rejected: Array = r
            .rejected
            .into_iter()
            .map(|(i, e)| {
                let err = to_js(e);
                let get = |k: &str| Reflect::get(&err, &k.into()).unwrap_or(JsValue::UNDEFINED);
                Obj::new()
                    .set("index", i as f64)
                    .set("code", get("code"))
                    .set("message", get("message"))
                    .done()
            })
            .collect();
        Ok(Obj::new()
            .set("accepted", accepted)
            .set("rejected", rejected)
            .done())
    }

    /// A signed request to be let back into a group this device lost step
    /// with, for the conversation to see.
    #[wasm_bindgen(js_name = rejoinRequest)]
    pub fn rejoin_request(&mut self, group_id: &str) -> Result<Vec<u8>, JsValue> {
        self.inner
            .rejoin_request(&self::group_id(group_id)?)
            .map_err(to_js)
    }

    /// Answers a rejoin request that arrived from `ircAccount`.
    pub fn readmit(
        &mut self,
        group_id: &str,
        request: &[u8],
        irc_account: &str,
    ) -> Result<JsValue, JsValue> {
        let g = self::group_id(group_id)?;
        Ok(commit(
            &self
                .inner
                .readmit(&g, request, irc_account)
                .map_err(to_js)?,
        ))
    }

    /// What to do about this account's device list, from the server's
    /// answer about this account (its directory: list and certificates).
    /// Returns `{ step: "publish", list, counter }` (upload it; on a refused
    /// counter read again and call again), `{ step: "current" }`, `{ step:
    /// "signed-out" }`, `{ step: "held", reason }` or `{ step: "not-yet" }`.
    #[wasm_bindgen(js_name = nextDeviceList)]
    pub fn next_device_list(&mut self, own: JsValue, now_ms: f64) -> Result<JsValue, JsValue> {
        let step = self
            .inner
            .next_device_list(&answer(&own)?, ms(now_ms)?)
            .map_err(to_js)?;
        Ok(match step {
            ListStep::Publish { list, counter } => Obj::new()
                .set("step", "publish")
                .set("list", bytes(&list))
                .set("counter", counter as f64),
            ListStep::Current => Obj::new().set("step", "current"),
            ListStep::SignedOut => Obj::new().set("step", "signed-out"),
            ListStep::Held(r) => Obj::new().set("step", "held").set("reason", r.as_str()),
            ListStep::NotYet => Obj::new().set("step", "not-yet"),
        }
        .done())
    }

    /// The newest list of this account this device checked, as it
    /// arrived: the `deviceList` an approver puts in the code handover and
    /// a device that holds the identity key puts in the account record.
    #[wasm_bindgen(getter, js_name = ownDeviceList)]
    pub fn own_device_list(&self) -> Option<Vec<u8>> {
        self.inner.own_device_list().map(<[u8]>::to_vec)
    }

    /// Records the list an approver handed over, or the account record
    /// carried, verified under this account's identity key. Call it after
    /// the certificate and before the first `nextDeviceList` or `admit` of
    /// this account; until then a list that leaves this device out is
    /// refused as `unanchored`.
    #[wasm_bindgen(js_name = anchorDeviceList)]
    pub fn anchor_device_list(&mut self, list: &[u8]) -> Result<(), JsValue> {
        self.inner.anchor_device_list(list).map_err(to_js)
    }

    /// The person signed out a device of this account here (hex id): the
    /// lists this device signs leave it out.
    #[wasm_bindgen(js_name = signOut)]
    pub fn sign_out(&mut self, device_id: &str) -> Result<(), JsValue> {
        let id = DeviceId::from_hex(device_id).map_err(to_js)?;
        self.inner.sign_out(id).map_err(to_js)
    }
}

/// The message tag's name, `+ircord/e2ee`.
#[wasm_bindgen(js_name = tagName)]
pub fn tag_name() -> String {
    ircord_e2ee::TAG_NAME.into()
}

/// The fixed `PRIVMSG` body sent with every envelope.
#[wasm_bindgen(js_name = placeholderBody)]
pub fn placeholder_body() -> String {
    ircord_e2ee::PLACEHOLDER_BODY.into()
}

/// A new random message id, for payloads the page builds itself.
#[wasm_bindgen(js_name = newMessageId)]
pub fn new_message_id() -> Result<String, JsValue> {
    ircord_e2ee::MessageId::random()
        .map(|id| id.to_hex())
        .map_err(to_js)
}

/// `m` or `a`: the class of a tag value, read without decrypting.
#[wasm_bindgen(js_name = envelopeClass)]
pub fn envelope_class(tag_value: &str) -> Result<String, JsValue> {
    let env = ircord_e2ee::Envelope::parse(tag_value).map_err(to_js)?;
    Ok(match env.class {
        ircord_e2ee::Class::Message => "m",
        ircord_e2ee::Class::Auxiliary => "a",
    }
    .into())
}

/// The PRF extension's `first` input for the passkey unlock, as text; the
/// page passes its UTF-8 bytes.
#[wasm_bindgen(js_name = passkeyPrfInput)]
pub fn passkey_prf_input() -> String {
    ircord_e2ee::PRF_INPUT.into()
}

/// Reads a passkey wrap without opening it: `{ account, identityKey,
/// credentialId }`.
#[wasm_bindgen(js_name = parsePasskeyWrap)]
pub fn parse_passkey_wrap(wrap: &[u8]) -> Result<JsValue, JsValue> {
    let w = ircord_e2ee::PasskeyWrap::from_bytes(wrap).map_err(to_js)?;
    Ok(Obj::new()
        .set("account", w.account.as_str())
        .set("identityKey", bytes(&w.identity_key))
        .set("credentialId", bytes(&w.credential_id))
        .done())
}

/// Seals a passkey's credential ID and PRF output to a desktop app's
/// one-time public key (`docs/wire.md` 12.5).
#[wasm_bindgen(js_name = sealHandoff)]
pub fn seal_handoff(
    public_key: &[u8],
    credential_id: &[u8],
    prf: &[u8],
) -> Result<Vec<u8>, JsValue> {
    let public_key = key32("hand-off key", public_key)?;
    ircord_e2ee::seal_handoff(&public_key, credential_id, prf).map_err(to_js)
}

/// Seals a passkey's credential ID and PRF output with the 32-byte hand-off
/// secret this page fetched for the hand-off over the person's session, so
/// that the app may turn the passkey on (`docs/wire.md` 12.5.1).
#[wasm_bindgen(js_name = sealHandoffWithSecret)]
pub fn seal_handoff_with_secret(
    public_key: &[u8],
    credential_id: &[u8],
    prf: &[u8],
    secret: &[u8],
) -> Result<Vec<u8>, JsValue> {
    let public_key = key32("hand-off key", public_key)?;
    ircord_e2ee::seal_handoff_with_secret(&public_key, credential_id, prf, secret).map_err(to_js)
}

/// A desktop app's one-time key for a passkey hand-off. Kept in memory for
/// one sign-in or unlock; never saved.
#[wasm_bindgen]
pub struct E2eeHandoffKey {
    inner: ircord_e2ee::HandoffKey,
}

#[wasm_bindgen]
impl E2eeHandoffKey {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Result<E2eeHandoffKey, JsValue> {
        ircord_e2ee::HandoffKey::generate()
            .map(|inner| Self { inner })
            .map_err(to_js)
    }

    #[wasm_bindgen(getter, js_name = publicKey)]
    pub fn public_key(&self) -> Vec<u8> {
        self.inner.public_key().to_vec()
    }

    /// Opens what the page sealed. Frees the key: an app opens one
    /// hand-off per key pair. The passkey's output stays inside the result,
    /// which only `E2eeDevice.createFromHandoff` and `unlockWithHandoff`
    /// take: this result may open a wrap, never seal one. To turn a passkey
    /// on, use `openWithSecret`.
    pub fn open(self, sealed: &[u8]) -> Result<E2eePasskeyUnlock, JsValue> {
        self.inner
            .open(sealed)
            .map(|inner| E2eePasskeyUnlock { inner })
            .map_err(to_js)
    }

    /// Opens a hand-off that must carry `secret`, the hand-off secret the
    /// server gave this app for it, and be of `credentialId`, the passkey
    /// the person chose to turn on. Frees the key. The result may seal a
    /// wrap (`E2eeDevice.sealPasskeyWrapFromHandoff`); the passkey's output
    /// stays inside it.
    #[wasm_bindgen(js_name = openWithSecret)]
    pub fn open_with_secret(
        self,
        sealed: &[u8],
        secret: &[u8],
        credential_id: &[u8],
    ) -> Result<E2eeAuthenticatedUnlock, JsValue> {
        self.inner
            .open_with_secret(sealed, secret, credential_id)
            .map(|inner| E2eeAuthenticatedUnlock { inner })
            .map_err(to_js)
    }
}

/// A passkey prompt's result that a page handed to this app with the
/// hand-off secret the app expected.
#[wasm_bindgen]
pub struct E2eeAuthenticatedUnlock {
    inner: ircord_e2ee::AuthenticatedUnlock,
}

#[wasm_bindgen]
impl E2eeAuthenticatedUnlock {
    /// The passkey's credential ID, the passkey the wrap is for.
    #[wasm_bindgen(getter, js_name = credentialId)]
    pub fn credential_id(&self) -> Vec<u8> {
        self.inner.credential_id.clone()
    }
}

/// A passkey prompt's result that a page handed to this app.
#[wasm_bindgen]
pub struct E2eePasskeyUnlock {
    inner: ircord_e2ee::PasskeyUnlock,
}

#[wasm_bindgen]
impl E2eePasskeyUnlock {
    /// The passkey's credential ID, to pick its wrap.
    #[wasm_bindgen(getter, js_name = credentialId)]
    pub fn credential_id(&self) -> Vec<u8> {
        self.inner.credential_id.clone()
    }
}

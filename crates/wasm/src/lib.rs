//! The core for JavaScript, through wasm-bindgen.
//!
//! Bytes cross as `Uint8Array`, group and device ids as lowercase hex, and
//! payloads as their JSON text (see `docs/wire.md`). Every method that fails
//! throws an `Error` whose `code` property names the kind of failure, for
//! example `identity-changed` or `sender-mismatch`. The state blob is handed
//! to the `StateStore` the page provides after every change.

use ircord_e2ee::{
    Commit, CommitApplied, Device, DeviceRef, Error, GroupIdBytes, Payload, Received, Storage,
    Trust,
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

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(what: &str, s: &str) -> Result<Vec<u8>, JsValue> {
    let bad = || js_error("malformed", &format!("{what} is not lowercase hex"));
    if !s.len().is_multiple_of(2) || s.bytes().any(|c| !matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(bad());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| bad()))
        .collect()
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
        Error::State(_) => "state",
        Error::UnknownGroup => "unknown-group",
        Error::Mls(_) => "mls",
        Error::Storage(_) => "storage",
        Error::Random => "random",
        _ => "error",
    };
    let err = js_error(code, &e.to_string());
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
        .set("groupId", hex(&c.group_id.0))
        .set("epoch", c.epoch as f64)
        .set("commit", bytes(&c.commit))
        .set("welcome", opt_bytes(c.welcome.as_deref()))
        .set("groupInfo", opt_bytes(c.group_info.as_deref()))
        .done()
}

fn applied(c: &CommitApplied) -> JsValue {
    Obj::new()
        .set("groupId", hex(&c.group_id.0))
        .set("epoch", c.epoch as f64)
        .set("committer", device_ref(&c.committer))
        .set("added", device_refs(&c.added))
        .set("removed", device_refs(&c.removed))
        .set("removedSelf", c.removed_self)
        .done()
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

    #[wasm_bindgen(js_name = certifyDevice)]
    pub fn certify_device(&self, request: &[u8]) -> Result<Vec<u8>, JsValue> {
        self.inner
            .certify_device(request)
            .map(|c| c.to_bytes())
            .map_err(to_js)
    }

    #[wasm_bindgen(js_name = installCertificate)]
    pub fn install_certificate(&mut self, certificate: &[u8]) -> Result<(), JsValue> {
        self.inner.install_certificate(certificate).map_err(to_js)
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
        Ok(forgotten.iter().map(|g| JsValue::from(hex(&g.0))).collect())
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

    #[wasm_bindgen(js_name = startDm)]
    pub fn start_dm(&mut self, peer: &str, key_packages: &Array) -> Result<JsValue, JsValue> {
        let kps = byte_list(key_packages)?;
        let s = self.inner.start_dm(peer, &kps).map_err(to_js)?;
        Ok(Obj::new()
            .set("groupId", hex(&s.group_id.0))
            .set("peer", s.peer.as_str())
            .set("commit", bytes(&s.commit))
            .set("welcome", bytes(&s.welcome))
            .set("groupInfo", opt_bytes(s.group_info.as_deref()))
            .done())
    }

    #[wasm_bindgen(js_name = joinDm)]
    pub fn join_dm(&mut self, welcome: &[u8]) -> Result<JsValue, JsValue> {
        let j = self.inner.join_dm(welcome).map_err(to_js)?;
        Ok(Obj::new()
            .set("groupId", hex(&j.group_id.0))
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
                    .set("groupId", hex(&id.0))
                    .set("peer", peer.as_str())
                    .done()
            })
            .collect()
    }

    pub fn members(&self, group_id: &str) -> Result<JsValue, JsValue> {
        let g = GroupIdBytes(unhex("group id", group_id)?);
        Ok(device_refs(&self.inner.members(&g).map_err(to_js)?))
    }

    pub fn epoch(&self, group_id: &str) -> Result<f64, JsValue> {
        let g = GroupIdBytes(unhex("group id", group_id)?);
        self.inner.epoch(&g).map(|e| e as f64).map_err(to_js)
    }

    #[wasm_bindgen(js_name = isActive)]
    pub fn is_active(&self, group_id: &str) -> Result<bool, JsValue> {
        let g = GroupIdBytes(unhex("group id", group_id)?);
        self.inner.is_active(&g).map_err(to_js)
    }

    #[wasm_bindgen(js_name = forgetGroup)]
    pub fn forget_group(&mut self, group_id: &str) -> Result<(), JsValue> {
        let g = GroupIdBytes(unhex("group id", group_id)?);
        self.inner.forget_group(&g).map_err(to_js)
    }

    /// Encrypts a payload given as JSON. Returns the tag values, one per line.
    pub fn encrypt(&mut self, group_id: &str, payload_json: &str) -> Result<Array, JsValue> {
        let g = GroupIdBytes(unhex("group id", group_id)?);
        let payload = Payload::from_json(payload_json.as_bytes()).map_err(to_js)?;
        let tags = self.inner.encrypt(&g, &payload).map_err(to_js)?;
        Ok(tags.into_iter().map(JsValue::from).collect())
    }

    /// Encrypts plain text with a new message id. Returns `{ id, tags }`.
    #[wasm_bindgen(js_name = encryptText)]
    pub fn encrypt_text(&mut self, group_id: &str, text: &str) -> Result<JsValue, JsValue> {
        let g = GroupIdBytes(unhex("group id", group_id)?);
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
                    .set("groupId", hex(&group_id.0))
                    .set("sender", device_ref(&sender))
                    .set(
                        "payload",
                        String::from_utf8(payload.to_bytes()).unwrap_or_default(),
                    )
                    .done(),
                Received::Partial { group_id, have, of } => Obj::new()
                    .set("kind", "partial")
                    .set("groupId", hex(&group_id.0))
                    .set("have", have)
                    .set("of", of)
                    .done(),
                Received::Own { group_id } => Obj::new()
                    .set("kind", "own")
                    .set("groupId", hex(&group_id.0))
                    .done(),
            },
        )
    }

    #[wasm_bindgen(js_name = addDevices)]
    pub fn add_devices(
        &mut self,
        group_id: &str,
        key_packages: &Array,
    ) -> Result<JsValue, JsValue> {
        let g = GroupIdBytes(unhex("group id", group_id)?);
        let kps = byte_list(key_packages)?;
        Ok(commit(&self.inner.add_devices(&g, &kps).map_err(to_js)?))
    }

    /// Removes devices given as `[{ account, deviceId }]`.
    #[wasm_bindgen(js_name = removeDevices)]
    pub fn remove_devices(&mut self, group_id: &str, devices: &Array) -> Result<JsValue, JsValue> {
        let g = GroupIdBytes(unhex("group id", group_id)?);
        let refs = devices
            .iter()
            .map(|d| {
                let field = |k: &str| {
                    Reflect::get(&d, &k.into())
                        .ok()
                        .and_then(|v| v.as_string())
                        .ok_or_else(|| js_error("malformed", "expected { account, deviceId }"))
                };
                Ok(DeviceRef {
                    account: field("account")?,
                    device_id: ircord_e2ee::DeviceId::from_hex(&field("deviceId")?)
                        .map_err(to_js)?,
                })
            })
            .collect::<Result<Vec<_>, JsValue>>()?;
        Ok(commit(
            &self.inner.remove_devices(&g, &refs).map_err(to_js)?,
        ))
    }

    #[wasm_bindgen(js_name = selfUpdate)]
    pub fn self_update(&mut self, group_id: &str) -> Result<JsValue, JsValue> {
        let g = GroupIdBytes(unhex("group id", group_id)?);
        Ok(commit(&self.inner.self_update(&g).map_err(to_js)?))
    }

    #[wasm_bindgen(js_name = confirmCommit)]
    pub fn confirm_commit(&mut self, group_id: &str) -> Result<(), JsValue> {
        let g = GroupIdBytes(unhex("group id", group_id)?);
        self.inner.confirm_commit(&g).map_err(to_js)
    }

    #[wasm_bindgen(js_name = discardCommit)]
    pub fn discard_commit(&mut self, group_id: &str) -> Result<(), JsValue> {
        let g = GroupIdBytes(unhex("group id", group_id)?);
        self.inner.discard_commit(&g).map_err(to_js)
    }

    #[wasm_bindgen(js_name = processCommit)]
    pub fn process_commit(&mut self, commit: &[u8]) -> Result<JsValue, JsValue> {
        Ok(applied(&self.inner.process_commit(commit).map_err(to_js)?))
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

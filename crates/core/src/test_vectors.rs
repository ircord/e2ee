//! Shared test vectors. The files under `test-vectors/` are checked by the
//! native tests and by the wasm tests with this same code, so both builds
//! must agree on every byte. `generate` writes them;
//! `cargo run -p ircord-e2ee --example generate-vectors --features test-vectors`
//! calls it.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde_json::{Value, json};

use crate::codec::hex;
use crate::handshake::{self, ObjectKind};
use crate::passkey::{AccountRecord, PasskeyWrap, open_identity, open_record, seal_identity};
use crate::testing::{Directory, NOW};
use crate::{
    AccountAnswer, AccountIdentity, Admin, Body, CertificateRequest, Device, DeviceCertificate,
    DeviceId, DeviceKey, DeviceList, Envelope, GroupIdBytes, GroupSettings, HandoffKey,
    ListRefused, ListState, ListStep, MemoryStorage, Payload, Received, RejoinRequest,
    SecurityCode,
};

/// The vector files, by name. `run` takes one of these names.
pub const FILES: &[&str] = &[
    "certificates",
    "envelopes",
    "payloads",
    "split",
    "security-codes",
    "groups",
    "handshake",
    "group-ids",
    "files",
    "dm",
    "passkey",
    "handoff",
    "state-v2",
    "state-v3",
    "admission",
];

type R<T> = core::result::Result<T, String>;

fn unhex(s: &str) -> R<Vec<u8>> {
    let digit = |c: u8| match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        _ => Err(format!("not lowercase hex: {s}")),
    };
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(format!("odd hex length: {s}"));
    }
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| Ok((digit(p[0])? << 4) | digit(p[1])?))
        .collect()
}

fn unhex32(s: &str) -> R<[u8; 32]> {
    unhex(s)?
        .try_into()
        .map_err(|_| "expected 32 bytes".to_string())
}

fn str_field<'a>(v: &'a Value, k: &str) -> R<&'a str> {
    v.get(k)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing string field {k}"))
}

fn list<'a>(v: &'a Value, k: &str) -> R<&'a Vec<Value>> {
    v.get(k)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("missing list {k}"))
}

fn check(cond: bool, what: impl FnOnce() -> String) -> R<()> {
    if cond { Ok(()) } else { Err(what()) }
}

/// Checks one vector file. Returns the number of cases checked.
pub fn run(name: &str, json: &str) -> R<usize> {
    let v: Value = serde_json::from_str(json).map_err(|e| format!("{name}: {e}"))?;
    let n = match name {
        "certificates" => certificates(&v),
        "envelopes" => envelopes(&v),
        "payloads" => payloads(&v),
        "split" => split(&v),
        "security-codes" => security_codes(&v),
        "groups" => groups(&v),
        "handshake" => handshake_vectors(&v),
        "group-ids" => group_ids(&v),
        "files" => files(&v),
        "dm" => dm(&v),
        "passkey" => passkey(&v),
        "handoff" => handoff(&v),
        "state-v2" => state_v2(&v),
        "state-v3" => state_v3(&v),
        "admission" => admission(&v),
        _ => Err(format!("unknown vector file {name}")),
    }
    .map_err(|e| format!("{name}: {e}"))?;
    check(n > 0, || format!("{name}: no cases"))?;
    Ok(n)
}

fn certificates(v: &Value) -> R<usize> {
    let mut n = 0;
    for case in list(v, "valid")? {
        let identity = AccountIdentity::from_seed(&unhex32(str_field(case, "identity_seed")?)?);
        let key = DeviceKey::from_seed(&unhex32(str_field(case, "device_seed")?)?);
        let device_id =
            DeviceId::from_hex(str_field(case, "device_id")?).map_err(|e| e.to_string())?;
        let account = str_field(case, "account")?;
        let request =
            CertificateRequest::new(account, device_id, &key).map_err(|e| e.to_string())?;
        check(
            hex(&request.to_bytes()) == str_field(case, "request")?,
            || format!("request bytes differ for {account}"),
        )?;
        let cert = identity
            .certify(account, &request)
            .map_err(|e| e.to_string())?;
        check(
            hex(&cert.to_bytes()) == str_field(case, "certificate")?,
            || format!("certificate bytes differ for {account}"),
        )?;
        DeviceCertificate::from_bytes(&cert.to_bytes()).map_err(|e| e.to_string())?;
        n += 1;
    }
    for case in list(v, "invalid")? {
        let bytes = unhex(str_field(case, "certificate")?)?;
        check(DeviceCertificate::from_bytes(&bytes).is_err(), || {
            format!(
                "accepted invalid certificate: {}",
                str_field(case, "why").unwrap_or("")
            )
        })?;
        n += 1;
    }
    Ok(n)
}

fn envelopes(v: &Value) -> R<usize> {
    let mut n = 0;
    for case in list(v, "valid")? {
        let value = str_field(case, "value")?;
        let env = Envelope::parse(value).map_err(|e| format!("{value}: {e}"))?;
        let class = match env.class {
            crate::Class::Message => "m",
            crate::Class::Auxiliary => "a",
        };
        check(class == str_field(case, "class")?, || {
            format!("{value}: class")
        })?;
        check(
            hex(&env.mls_message) == str_field(case, "mls_message")?,
            || format!("{value}: bytes"),
        )?;
        check(env.encode() == value, || {
            format!("{value}: re-encoding differs")
        })?;
        n += 1;
    }
    for case in list(v, "invalid")? {
        let value = case.as_str().ok_or("invalid cases are strings")?;
        check(Envelope::parse(value).is_err(), || {
            format!("accepted {value:?}")
        })?;
        n += 1;
    }
    Ok(n)
}

fn payloads(v: &Value) -> R<usize> {
    let mut n = 0;
    for case in list(v, "valid")? {
        let input = str_field(case, "json")?;
        let p = Payload::from_bytes(input.as_bytes()).map_err(|e| format!("{input}: {e}"))?;
        let canonical = String::from_utf8(p.to_bytes()).map_err(|e| e.to_string())?;
        check(canonical == str_field(case, "canonical")?, || {
            format!("{input}: canonical form is {canonical}")
        })?;
        n += 1;
    }
    for case in list(v, "invalid")? {
        let input = case.as_str().ok_or("invalid cases are strings")?;
        check(Payload::from_bytes(input.as_bytes()).is_err(), || {
            format!("accepted {input}")
        })?;
        n += 1;
    }
    Ok(n)
}

fn split(v: &Value) -> R<usize> {
    let mut n = 0;
    for case in list(v, "cases")? {
        let p =
            Payload::from_bytes(str_field(case, "json")?.as_bytes()).map_err(|e| e.to_string())?;
        let max = case
            .get("max_len")
            .and_then(Value::as_u64)
            .ok_or("missing max_len")? as usize;
        let parts: Vec<String> = p
            .split(max)
            .map_err(|e| e.to_string())?
            .iter()
            .map(|p| String::from_utf8(p.to_bytes()).expect("JSON is UTF-8"))
            .collect();
        let expected: Vec<&str> = list(case, "parts")?
            .iter()
            .map(|p| p.as_str().unwrap_or(""))
            .collect();
        check(parts == expected, || format!("parts differ: {parts:?}"))?;
        n += 1;
    }
    Ok(n)
}

fn security_codes(v: &Value) -> R<usize> {
    let mut n = 0;
    for case in list(v, "cases")? {
        let a = (
            str_field(case, "a_account")?,
            unhex32(str_field(case, "a_identity_key")?)?,
        );
        let b = (
            str_field(case, "b_account")?,
            unhex32(str_field(case, "b_identity_key")?)?,
        );
        let code = SecurityCode::derive((a.0, &a.1), (b.0, &b.1)).map_err(|e| e.to_string())?;
        let reverse = SecurityCode::derive((b.0, &b.1), (a.0, &a.1)).map_err(|e| e.to_string())?;
        check(code == reverse, || "not symmetric".into())?;
        check(code.digits() == str_field(case, "digits")?, || {
            format!("digits are {}", code.digits())
        })?;
        check(code.qr_payload() == str_field(case, "qr")?, || {
            format!("qr is {}", code.qr_payload())
        })?;
        n += 1;
    }
    Ok(n)
}

fn hex_list(v: &Value, k: &str) -> R<Vec<Vec<u8>>> {
    list(v, k)?
        .iter()
        .map(|x| unhex(x.as_str().ok_or("hex strings")?))
        .collect()
}

fn u64_field(v: &Value, k: &str) -> R<u64> {
    v.get(k)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("missing number {k}"))
}

fn admin_from(v: &Value) -> R<Admin> {
    Ok(Admin {
        account: str_field(v, "account")?.to_owned(),
        identity_key: unhex32(str_field(v, "identity_key")?)?,
    })
}

fn invalid_cases(v: &Value, k: &str, accepts: impl Fn(&[u8]) -> bool) -> R<usize> {
    let mut n = 0;
    for case in list(v, k)? {
        let bytes = unhex(str_field(case, "bytes")?)?;
        check(!accepts(&bytes), || {
            format!("{k}: accepted {}", str_field(case, "why").unwrap_or(""))
        })?;
        n += 1;
    }
    Ok(n)
}

/// Device lists, group settings and rejoin requests.
fn groups(v: &Value) -> R<usize> {
    let mut n = 0;
    for case in list(v, "device_lists")? {
        let identity = AccountIdentity::from_seed(&unhex32(str_field(case, "identity_seed")?)?);
        let devices = hex_list(case, "devices")?
            .into_iter()
            .map(|d| {
                d.try_into()
                    .map(DeviceId)
                    .map_err(|_| "16-byte ids".to_string())
            })
            .collect::<R<Vec<_>>>()?;
        let list = DeviceList::sign(
            &identity,
            str_field(case, "account")?,
            u64_field(case, "counter")?,
            &devices,
        )
        .map_err(|e| e.to_string())?;
        let bytes = unhex(str_field(case, "bytes")?)?;
        check(list.to_bytes() == bytes, || {
            "device list bytes differ".into()
        })?;
        let parsed = DeviceList::from_bytes(&bytes).map_err(|e| e.to_string())?;
        check(parsed == list, || "device list parse differs".into())?;
        n += 1;
    }
    n += invalid_cases(v, "invalid_device_lists", |b| {
        DeviceList::from_bytes(b).is_ok()
    })?;
    for case in list(v, "settings")? {
        let settings = GroupSettings {
            title: str_field(case, "title")?.to_owned(),
            creator: admin_from(case.get("creator").ok_or("missing creator")?)?,
            admins: list(case, "admins")?
                .iter()
                .map(admin_from)
                .collect::<R<Vec<_>>>()?,
        };
        let bytes = unhex(str_field(case, "bytes")?)?;
        check(settings.to_bytes() == bytes, || {
            "settings bytes differ".into()
        })?;
        let parsed = GroupSettings::from_bytes(&bytes).map_err(|e| e.to_string())?;
        check(parsed == settings, || "settings parse differs".into())?;
        n += 1;
    }
    n += invalid_cases(v, "invalid_settings", |b| {
        GroupSettings::from_bytes(b).is_ok()
    })?;
    for case in list(v, "rejoin_requests")? {
        let key = DeviceKey::from_seed(&unhex32(str_field(case, "device_seed")?)?);
        let group_id: [u8; 16] = unhex(str_field(case, "group_id")?)?
            .try_into()
            .map_err(|_| "16-byte group id")?;
        let request = RejoinRequest::sign(
            &key,
            group_id,
            u64_field(case, "epoch")?,
            unhex(str_field(case, "key_package")?)?,
        );
        let bytes = unhex(str_field(case, "bytes")?)?;
        check(request.to_bytes() == bytes, || "rejoin bytes differ".into())?;
        RejoinRequest::from_bytes(&bytes)
            .and_then(|r| r.verify(&key.public_key()))
            .map_err(|e| e.to_string())?;
        n += 1;
    }
    n += invalid_cases(v, "invalid_rejoin_requests", |b| {
        RejoinRequest::from_bytes(b).is_ok()
    })?;
    Ok(n)
}

/// Handshake objects, and the lines that carry them.
fn handshake_vectors(v: &Value) -> R<usize> {
    let kind_of = |case: &Value| -> R<ObjectKind> {
        ObjectKind::from_letter(str_field(case, "kind")?).map_err(|e| e.to_string())
    };
    let mut n = 0;
    for case in list(v, "objects")? {
        let kind = kind_of(case)?;
        let bytes = unhex(str_field(case, "bytes")?)?;
        let again = handshake::reencode(kind, &bytes).map_err(|e| e.to_string())?;
        check(again == bytes, || "object does not re-encode".into())?;
        let transfer: [u8; 16] = unhex(str_field(case, "transfer")?)?
            .try_into()
            .map_err(|_| "16-byte transfer")?;
        let lines = handshake::split(kind, transfer, &bytes).map_err(|e| e.to_string())?;
        let expected: Vec<&str> = list(case, "lines")?
            .iter()
            .map(|l| l.as_str().unwrap_or(""))
            .collect();
        check(lines == expected, || "lines differ".into())?;
        let parsed = lines
            .iter()
            .rev()
            .map(|l| handshake::Line::parse(l))
            .collect::<crate::Result<Vec<_>>>()
            .map_err(|e| e.to_string())?;
        let joined = handshake::join(&parsed).map_err(|e| e.to_string())?;
        check(joined == (kind, bytes), || "lines do not join".into())?;
        n += 1;
    }
    for case in list(v, "invalid_objects")? {
        let kind = kind_of(case)?;
        let bytes = unhex(str_field(case, "bytes")?)?;
        check(handshake::reencode(kind, &bytes).is_err(), || {
            format!("accepted object: {}", str_field(case, "why").unwrap_or(""))
        })?;
        n += 1;
    }
    for case in list(v, "invalid_lines")? {
        let line = case.as_str().ok_or("invalid lines are strings")?;
        check(handshake::Line::parse(line).is_err(), || {
            format!("accepted line {line:?}")
        })?;
        n += 1;
    }
    Ok(n)
}

fn group_ids(v: &Value) -> R<usize> {
    let mut n = 0;
    for case in list(v, "valid")? {
        let text = case.as_str().ok_or("valid cases are strings")?;
        let id = GroupIdBytes::from_hex(text).map_err(|e| format!("{text}: {e}"))?;
        check(id.to_hex() == text, || format!("{text}: round trip"))?;
        n += 1;
    }
    for case in list(v, "invalid")? {
        let text = str_field(case, "id")?;
        check(GroupIdBytes::from_hex(text).is_err(), || {
            format!(
                "accepted {text:?}: {}",
                str_field(case, "why").unwrap_or("")
            )
        })?;
        n += 1;
    }
    Ok(n)
}

fn files(v: &Value) -> R<usize> {
    let mut n = 0;
    for case in list(v, "valid")? {
        let plain = unhex(str_field(case, "plaintext")?)?;
        let file = unhex(str_field(case, "file")?)?;
        let (key, sha256) = (str_field(case, "key")?, str_field(case, "sha256")?);
        let key_bytes: [u8; crate::FILE_KEY_LEN] = URL_SAFE_NO_PAD
            .decode(key)
            .map_err(|e| e.to_string())?
            .try_into()
            .map_err(|_| "key is not 32 bytes".to_string())?;
        let nonce: [u8; crate::FILE_NONCE_LEN] = unhex(str_field(case, "nonce")?)?
            .try_into()
            .map_err(|_| "nonce is not 12 bytes".to_string())?;
        let sealed =
            crate::file::seal_with(&key_bytes, &nonce, &plain).map_err(|e| e.to_string())?;
        check(sealed.bytes == file, || "sealed bytes differ".into())?;
        check(sealed.key == key && sealed.sha256 == sha256, || {
            "key or sha256 text differs".into()
        })?;
        let opened = crate::open_file(&file, key, sha256).map_err(|e| e.to_string())?;
        check(opened == plain, || "opened bytes differ".into())?;
        n += 1;
    }
    for case in list(v, "invalid")? {
        let file = unhex(str_field(case, "file")?)?;
        check(
            crate::open_file(&file, str_field(case, "key")?, str_field(case, "sha256")?).is_err(),
            || format!("opened: {}", str_field(case, "why").unwrap_or("")),
        )?;
        n += 1;
    }
    Ok(n)
}

fn received_text(r: &Received) -> Option<String> {
    match r {
        Received::Message {
            payload:
                Payload {
                    body: Body::Message { text, .. },
                    ..
                },
            ..
        } => Some(text.clone()),
        _ => None,
    }
}

/// Replays a direct message transcript made natively: Bob's device is opened
/// from its saved state, joins from the Welcome, and processes every step.
fn dm(v: &Value) -> R<usize> {
    let state = unhex(str_field(v, "bob_state")?)?;
    let mut bob = Device::open(MemoryStorage::with_state(state)).map_err(|e| e.to_string())?;
    let mut group = None;
    let mut n = 0;
    for step in list(v, "steps")? {
        if let Some(w) = step.get("welcome").and_then(Value::as_str) {
            let joined = bob.join_dm(&unhex(w)?).map_err(|e| format!("join: {e}"))?;
            check(
                hex(&joined.group_id.0) == str_field(step, "group_id")?,
                || "group id differs".into(),
            )?;
            check(joined.peer == str_field(step, "peer")?, || {
                "peer differs".into()
            })?;
            group = Some(joined.group_id);
        } else if let Some(c) = step.get("commit").and_then(Value::as_str) {
            let applied = bob
                .process_commit(&unhex(c)?)
                .map_err(|e| format!("commit: {e}"))?;
            let epoch = step
                .get("epoch")
                .and_then(Value::as_u64)
                .ok_or("missing epoch")?;
            check(applied.epoch == epoch, || {
                format!("epoch {} != {epoch}", applied.epoch)
            })?;
        } else if let Some(tags) = step.get("message").and_then(Value::as_array) {
            let account = str_field(step, "account")?;
            let mut last = None;
            for tag in tags {
                let tag = tag.as_str().ok_or("tags are strings")?;
                last = Some(bob.receive(tag, account));
            }
            let last = last.ok_or("empty message step")?;
            match step.get("text").and_then(Value::as_str) {
                Some(text) => {
                    let r = last.map_err(|e| format!("receive: {e}"))?;
                    check(received_text(&r).as_deref() == Some(text), || {
                        format!("expected {text:?}, got {r:?}")
                    })?;
                }
                None => check(last.is_err(), || "a bad message was accepted".into())?,
            }
        } else {
            return Err(format!("unknown step {step}"));
        }
        n += 1;
    }
    let group: GroupIdBytes = group.ok_or("no welcome step")?;
    check(
        bob.members(&group).map_err(|e| e.to_string())?.len() == 2,
        || "member count".into(),
    )?;
    Ok(n)
}

/// Writes the vector files' contents. The direct message transcript and the
/// hand-offs use fresh random keys each time; the rest is deterministic.
/// `state-v2.json` and `state-v3.json` were made by the version 2 and 3
/// cores and are not written here.
pub fn generate() -> Vec<(&'static str, String)> {
    let pretty = |v: Value| serde_json::to_string_pretty(&v).expect("JSON") + "\n";
    vec![
        ("certificates", pretty(gen_certificates())),
        ("envelopes", pretty(gen_envelopes())),
        ("payloads", pretty(gen_payloads())),
        ("split", pretty(gen_split())),
        ("security-codes", pretty(gen_security_codes())),
        ("groups", pretty(gen_groups())),
        ("handshake", pretty(gen_handshake())),
        ("group-ids", pretty(gen_group_ids())),
        ("files", pretty(gen_files())),
        ("dm", pretty(gen_dm())),
        ("passkey", pretty(gen_passkey())),
        ("handoff", pretty(gen_handoff())),
        ("admission", pretty(gen_admission())),
    ]
}

fn gen_certificates() -> Value {
    let mut valid = Vec::new();
    let mut first = None;
    for (seed, account) in [
        (1u8, "alice"),
        (2, "bob"),
        (3, "ñandú"),
        (4, &*"x".repeat(64)),
    ] {
        let identity_seed = [seed; 32];
        let device_seed = [seed + 100; 32];
        let device_id = DeviceId([seed + 200; 16]);
        let identity = AccountIdentity::from_seed(&identity_seed);
        let key = DeviceKey::from_seed(&device_seed);
        let request = CertificateRequest::new(account, device_id, &key).expect("valid");
        let cert = identity.certify(account, &request).expect("valid");
        first.get_or_insert_with(|| cert.to_bytes());
        valid.push(json!({
            "account": account,
            "identity_seed": hex(&identity_seed),
            "device_seed": hex(&device_seed),
            "device_id": device_id.to_hex(),
            "request": hex(&request.to_bytes()),
            "certificate": hex(&cert.to_bytes()),
        }));
    }
    let good = first.expect("one case");
    let flip = |i: usize, why: &str| {
        let mut b = good.clone();
        b[i] ^= 1;
        json!({"why": why, "certificate": hex(&b)})
    };
    let mut invalid = vec![
        flip(0, "unknown version"),
        flip(3, "account changed"),
        flip(10, "identity key changed"),
        flip(40, "device id changed"),
        flip(60, "device key changed"),
    ];
    let mut sig = good.clone();
    let last = sig.len() - 1;
    sig[last] ^= 1;
    invalid.push(json!({"why": "signature changed", "certificate": hex(&sig)}));
    invalid.push(json!({"why": "truncated", "certificate": hex(&good[..good.len() - 1])}));
    let mut long = good.clone();
    long.push(0);
    invalid.push(json!({"why": "trailing byte", "certificate": hex(&long)}));
    invalid.push(json!({"why": "empty", "certificate": ""}));
    json!({"valid": valid, "invalid": invalid})
}

fn gen_envelopes() -> Value {
    let mut valid = Vec::new();
    for (class, bytes) in [
        (crate::Class::Message, vec![0u8]),
        (crate::Class::Message, vec![0, 1, 2]),
        (crate::Class::Auxiliary, (0..=255).collect::<Vec<u8>>()),
        (crate::Class::Message, vec![0xfb, 0xff, 0xbf]),
    ] {
        let env = Envelope {
            class,
            mls_message: bytes.clone(),
        };
        valid.push(json!({
            "value": env.encode(),
            "class": if class == crate::Class::Message { "m" } else { "a" },
            "mls_message": hex(&bytes),
        }));
    }
    let invalid = [
        "",
        "1",
        "1.m",
        "1.m.",
        "0.m.AA",
        "2.m.AA",
        "1.x.AA",
        "1.M.AA",
        "1.m.AA==",
        "1.m.A",
        "1.m.AB",
        "1.m.+/8",
        "1.m.AA AA",
        "1.m.AA.AA",
        " 1.m.AA",
        "1.m.AA\n",
    ];
    json!({"valid": valid, "invalid": invalid})
}

fn gen_payloads() -> Value {
    let id = "000102030405060708090a0b0c0d0e0f";
    let other = "f0e0d0c0b0a090807060504030201000";
    let valid_inputs = [
        format!(r#"{{"v":1,"id":"{id}","t":"msg","text":"hello"}}"#),
        format!(r#"{{"t":"msg","text":"waves","kind":"action","id":"{id}","v":1}}"#),
        format!(r#"{{"v":1,"id":"{id}","t":"msg","text":"re","reply":"{other}"}}"#),
        format!(
            r#"{{"v":1,"id":"{id}","t":"msg","text":"","attachments":[{{"url":"https://f.example/x","key":"AAAA","sha256":"00","name":"a.png","mime":"image/png","size":3,"width":1,"height":1}}]}}"#
        ),
        format!(
            r#"{{"v":1,"id":"{id}","t":"msg","text":"","gif":{{"url":"https://g.example/1.gif","title":"cat"}}}}"#
        ),
        format!(r#"{{"v":1,"id":"{id}","t":"react","target":"{other}","emoji":"👍"}}"#),
        format!(
            r#"{{"v":1,"id":"{id}","t":"react","target":"{other}","emoji":"👍","remove":true}}"#
        ),
        format!(r#"{{"v":1,"id":"{id}","t":"edit","target":"{other}","text":"fixed"}}"#),
        format!(r#"{{"v":1,"id":"{id}","t":"delete","target":"{other}"}}"#),
        format!(r#"{{"v":1,"id":"{id}","t":"control","op":"encryption-on"}}"#),
        format!(r#"{{"v":1,"id":"{id}","t":"control","op":"encryption-off"}}"#),
        format!(r#"{{"v":1,"id":"{id}","t":"control","op":"left"}}"#),
        format!(r#"{{"v":1,"id":"{id}","t":"msg","text":"part","part":{{"i":1,"n":3}}}}"#),
        format!(r#"{{"v":1,"id":"{id}","t":"msg","text":"x","future":"ignored"}}"#),
    ];
    let valid: Vec<Value> = valid_inputs
        .iter()
        .map(|input| {
            let p = Payload::from_bytes(input.as_bytes()).expect("valid vector");
            json!({"json": input, "canonical": String::from_utf8(p.to_bytes()).expect("UTF-8")})
        })
        .collect();
    let invalid = vec![
        String::new(),
        "{}".into(),
        "[]".into(),
        "null".into(),
        format!(r#"{{"v":2,"id":"{id}","t":"msg","text":"x"}}"#),
        format!(r#"{{"id":"{id}","t":"msg","text":"x"}}"#),
        r#"{"v":1,"t":"msg","text":"x"}"#.to_string(),
        r#"{"v":1,"id":"00","t":"msg","text":"x"}"#.into(),
        format!(
            r#"{{"v":1,"id":"{}","t":"msg","text":"x"}}"#,
            id.to_uppercase()
        ),
        format!(r#"{{"v":1,"id":"{id}","t":"nope"}}"#),
        format!(r#"{{"v":1,"id":"{id}","t":"msg"}}"#),
        format!(r#"{{"v":1,"id":"{id}","t":"msg","text":5}}"#),
        format!(r#"{{"v":1,"id":"{id}","t":"msg","text":"x","kind":"shout"}}"#),
        format!(r#"{{"v":1,"id":"{id}","t":"control","op":"pause"}}"#),
        format!(r#"{{"v":1,"id":"{id}","t":"msg","text":"x","part":{{"i":0,"n":1}}}}"#),
        format!(r#"{{"v":1,"id":"{id}","t":"msg","text":"x","part":{{"i":3,"n":3}}}}"#),
        format!(r#"{{"v":1,"id":"{id}","t":"msg","text":"x","part":{{"i":0,"n":17}}}}"#),
        format!(
            r#"{{"v":1,"id":"{id}","t":"msg","text":"x","reply":"{other}","part":{{"i":1,"n":2}}}}"#
        ),
        format!(r#"{{"v":1,"id":"{id}","t":"delete","target":"{other}","part":{{"i":0,"n":2}}}}"#),
        format!(
            r#"{{"v":1,"id":"{id}","t":"msg","text":"{}"}}"#,
            "x".repeat(4096)
        ),
    ];
    json!({"valid": valid, "invalid": invalid})
}

fn gen_split() -> Value {
    let id = "000102030405060708090a0b0c0d0e0f";
    let other = "f0e0d0c0b0a090807060504030201000";
    let inputs = [
        (
            format!(r#"{{"v":1,"id":"{id}","t":"msg","text":"short"}}"#),
            200usize,
        ),
        (
            format!(
                r#"{{"v":1,"id":"{id}","t":"msg","text":"{}"}}"#,
                "abcdefghij".repeat(30)
            ),
            120,
        ),
        (
            format!(
                r#"{{"v":1,"id":"{id}","t":"msg","text":"{}","reply":"{other}"}}"#,
                "ü€😀".repeat(40)
            ),
            150,
        ),
        (
            json!({"v": 1, "id": id, "t": "edit", "target": other, "text": "q\"\\".repeat(60)})
                .to_string(),
            170,
        ),
    ];
    let cases: Vec<Value> = inputs
        .iter()
        .map(|(input, max)| {
            let p = Payload::from_bytes(input.as_bytes()).expect("valid");
            let parts: Vec<String> = p
                .split(*max)
                .expect("splits")
                .iter()
                .map(|p| String::from_utf8(p.to_bytes()).expect("UTF-8"))
                .collect();
            json!({"json": input, "max_len": max, "parts": parts})
        })
        .collect();
    json!({"cases": cases})
}

fn gen_security_codes() -> Value {
    let cases: Vec<Value> = [
        ("alice", [1u8; 32], "bob", [2u8; 32]),
        ("bob", [2u8; 32], "alice", [1u8; 32]),
        ("alice", [1u8; 32], "bob", [3u8; 32]),
        ("ñandú", [9u8; 32], "z", [0u8; 32]),
    ]
    .iter()
    .map(|(a, ka, b, kb)| {
        let code = SecurityCode::derive((a, ka), (b, kb)).expect("valid");
        json!({
            "a_account": a, "a_identity_key": hex(ka),
            "b_account": b, "b_identity_key": hex(kb),
            "digits": code.digits(), "qr": code.qr_payload(),
        })
    })
    .collect();
    json!({"cases": cases})
}

fn flip_last(mut b: Vec<u8>) -> Vec<u8> {
    let n = b.len();
    b[n - 1] ^= 1;
    b
}

fn with_version(b: &[u8], version: u8) -> Vec<u8> {
    [&[version][..], &b[1..]].concat()
}

fn gen_groups() -> Value {
    let identity = AccountIdentity::from_seed(&[0x11; 32]);
    let id = |s: u8| DeviceId([s; 16]);
    let lists = [
        DeviceList::sign(&identity, "alice", 1, &[id(1)]).expect("list"),
        DeviceList::sign(&identity, "alice", 7, &[id(3), id(1), id(2)]).expect("list"),
    ];
    let device_lists: Vec<Value> = lists
        .iter()
        .map(|l| {
            json!({
                "identity_seed": hex(&[0x11; 32]),
                "account": l.account,
                "counter": l.counter,
                "devices": l.devices.iter().map(|d| d.to_hex()).collect::<Vec<_>>(),
                "bytes": hex(&l.to_bytes()),
            })
        })
        .collect();
    let good = lists[1].to_bytes();
    // Swap the first two device ids: no longer ascending.
    let start = 1 + 1 + "alice".len() + 32 + 8 + 1;
    let mut unsorted = good.clone();
    unsorted[start..start + 32].rotate_left(16);
    let invalid_device_lists = vec![
        json!({"bytes": hex(&flip_last(good.clone())), "why": "bad signature"}),
        json!({"bytes": hex(&unsorted), "why": "ids not ascending"}),
        json!({"bytes": hex(&with_version(&good, 2)), "why": "unknown version"}),
        json!({"bytes": hex(&good[..good.len() - 1]), "why": "truncated"}),
        json!({"bytes": hex(&[good.clone(), vec![0]].concat()), "why": "trailing byte"}),
    ];

    let admin = |account: &str, key: u8| Admin {
        account: account.into(),
        identity_key: [key; 32],
    };
    let admin_json =
        |a: &Admin| json!({"account": a.account, "identity_key": hex(&a.identity_key)});
    let all = [
        GroupSettings {
            title: "Weekend plans".into(),
            creator: admin("alice", 1),
            admins: vec![],
        },
        GroupSettings {
            title: "Ünïcödé ✓".into(),
            creator: admin("carol", 3),
            admins: vec![admin("alice", 1), admin("bob", 2)],
        },
        GroupSettings {
            title: String::new(),
            creator: admin("dave", 4),
            admins: vec![],
        },
    ];
    let settings: Vec<Value> = all
        .iter()
        .map(|s| {
            json!({
                "title": s.title,
                "creator": admin_json(&s.creator),
                "admins": s.admins.iter().map(admin_json).collect::<Vec<_>>(),
                "bytes": hex(&s.to_bytes()),
            })
        })
        .collect();
    let changed = |f: &dyn Fn(&mut GroupSettings)| {
        let mut s = all[1].clone();
        f(&mut s);
        hex(&s.to_bytes())
    };
    let invalid_settings = vec![
        json!({"bytes": changed(&|s| s.admins.reverse()), "why": "admins out of order"}),
        json!({"bytes": changed(&|s| s.admins = vec![admin("carol", 3)]), "why": "creator listed as admin"}),
        json!({"bytes": changed(&|s| s.admins.push(admin("bob", 2))), "why": "an admin twice"}),
        json!({"bytes": changed(&|s| s.title = format!("a{}b", char::from(7u8))), "why": "control character in title"}),
        json!({"bytes": changed(&|s| s.title = "x".repeat(129)), "why": "title too long"}),
        json!({"bytes": hex(&[all[0].to_bytes(), vec![0]].concat()), "why": "trailing byte"}),
        json!({"bytes": hex(&with_version(&all[0].to_bytes(), 2)), "why": "unknown version"}),
    ];

    let key = DeviceKey::from_seed(&[0x22; 32]);
    let kp: Vec<u8> = (0..64).collect();
    let request = RejoinRequest::sign(&key, [0x33; 16], 42, kp.clone()).to_bytes();
    let rejoin_requests = vec![json!({
        "device_seed": hex(&[0x22; 32]),
        "group_id": hex(&[0x33; 16]),
        "epoch": 42,
        "key_package": hex(&kp),
        "bytes": hex(&request),
    })];
    let empty_kp = [&request[..1 + 16 + 8], &[0, 0, 0], &[0; 64][..]].concat();
    let invalid_rejoin_requests = vec![
        json!({"bytes": hex(&request[..request.len() - 1]), "why": "truncated"}),
        json!({"bytes": hex(&empty_kp), "why": "empty key package"}),
        json!({"bytes": hex(&with_version(&request, 2)), "why": "unknown version"}),
    ];
    json!({
        "device_lists": device_lists,
        "invalid_device_lists": invalid_device_lists,
        "settings": settings,
        "invalid_settings": invalid_settings,
        "rejoin_requests": rejoin_requests,
        "invalid_rejoin_requests": invalid_rejoin_requests,
    })
}

fn gen_handshake() -> Value {
    use handshake::*;
    let origin = Some(Origin {
        time: 1_795_856_196_123,
        msgid: b"01JD8X2G5K9Q".to_vec(),
        account: "bob".into(),
    });
    let reply = |directory| {
        DirectoryReply {
            account: "alice".into(),
            server: "chat.ircord.com".into(),
            directory,
        }
        .to_bytes()
        .expect("reply")
    };
    let welcome = |kind, replaces, origin, welcome: Vec<u8>| {
        WelcomeObject {
            group_id: [9; 16],
            epoch: 1,
            kind,
            replaces,
            origin,
            welcome,
        }
        .to_bytes()
        .expect("welcome")
    };
    let objects: Vec<(ObjectKind, Vec<u8>)> = vec![
        (
            ObjectKind::DirectoryRequest,
            DirectoryRequest {
                account: "alice".into(),
            }
            .to_bytes(),
        ),
        (
            ObjectKind::DirectoryReply,
            reply(Directory::Found {
                identity_key: [1; 32],
                device_list: vec![2; 100],
                entries: vec![
                    DirectoryEntry {
                        certificate: vec![3; 151],
                        key_package: vec![4; 431],
                    },
                    DirectoryEntry {
                        certificate: vec![5; 151],
                        key_package: vec![6; 431],
                    },
                ],
            }),
        ),
        (ObjectKind::DirectoryReply, reply(Directory::NotSetUp)),
        (
            ObjectKind::Commit,
            CommitObject {
                group_id: [7; 16],
                epoch: 3,
                origin: None,
                commit: (0..=255).collect(),
            }
            .to_bytes()
            .expect("commit"),
        ),
        (
            ObjectKind::Commit,
            CommitObject {
                group_id: [7; 16],
                epoch: 4,
                origin: origin.clone(),
                commit: vec![8; 1800],
            }
            .to_bytes()
            .expect("commit"),
        ),
        (
            ObjectKind::Welcome,
            welcome(
                ConversationKind::Group,
                None,
                None,
                (0..6000).map(|i| (i % 251) as u8).collect(),
            ),
        ),
        (
            ObjectKind::Welcome,
            welcome(ConversationKind::Dm, Some([11; 16]), origin, vec![12; 300]),
        ),
        (
            ObjectKind::WelcomeReceipt,
            WelcomeReceipt {
                group_id: [9; 16],
                epoch: 1,
            }
            .to_bytes(),
        ),
        (
            ObjectKind::LogRequest,
            LogRequest {
                group_id: [7; 16],
                from_epoch: 2,
            }
            .to_bytes(),
        ),
        (
            ObjectKind::RejoinRequest,
            RejoinRequest::sign(
                &DeviceKey::from_seed(&[0x22; 32]),
                [7; 16],
                2,
                vec![13; 431],
            )
            .to_bytes(),
        ),
        (
            ObjectKind::Notice,
            Notice {
                what: NoticeWhat::DeviceList,
                counter: 8,
            }
            .to_bytes(),
        ),
    ];
    let objects: Vec<Value> = objects
        .into_iter()
        .enumerate()
        .map(|(i, (kind, bytes))| {
            let transfer = [i as u8; 16];
            json!({
                "kind": kind.letter().to_string(),
                "transfer": hex(&transfer),
                "bytes": hex(&bytes),
                "lines": split(kind, transfer, &bytes).expect("split"),
            })
        })
        .collect();
    let receipt = WelcomeReceipt {
        group_id: [9; 16],
        epoch: 1,
    }
    .to_bytes();
    // A Welcome's kind byte follows version, group id and epoch.
    let at = 1 + 16 + 8;
    let dm = welcome(ConversationKind::Dm, Some([11; 16]), None, vec![1]);
    let mut group_replacing = dm.clone();
    group_replacing[at] = 1;
    let plain = welcome(ConversationKind::Dm, None, None, vec![1]);
    let mut bad_origin = plain.clone();
    bad_origin[at + 2] = 2;
    let mut short_replaces = plain.clone();
    short_replaces[at + 1] = 1;
    short_replaces.insert(at + 2, 0);
    let invalid_objects = vec![
        json!({"kind": "k", "bytes": hex(&receipt[..receipt.len() - 1]), "why": "truncated"}),
        json!({"kind": "k", "bytes": hex(&[receipt.clone(), vec![0]].concat()), "why": "trailing byte"}),
        json!({"kind": "k", "bytes": hex(&with_version(&receipt, 2)), "why": "unknown version"}),
        json!({"kind": "w", "bytes": hex(&group_replacing), "why": "a group that replaces a DM"}),
        json!({"kind": "w", "bytes": hex(&short_replaces), "why": "replaces of one byte"}),
        json!({"kind": "w", "bytes": hex(&bad_origin), "why": "origin flag 2"}),
        json!({"kind": "n", "bytes": "01030000000000000001", "why": "unknown what"}),
        json!({"kind": "q", "bytes": "0100", "why": "empty account"}),
        json!({"kind": "d", "bytes": "0105616c6963650001", "why": "empty server name"}),
        json!({
            "kind": "d",
            "bytes": format!("0105616c696365fe{}01", "61".repeat(254)),
            "why": "server name of 254 bytes",
        }),
    ];
    let t = "AQEBAQEBAQEBAQEBAQEBAQ";
    let invalid_lines = vec![
        format!("1.c.{t}.0.1.YWJj"),
        format!("h.x.{t}.0.1.YWJj"),
        format!("h.c.{t}.1.1.YWJj"),
        format!("h.c.{t}.01.2.YWJj"),
        format!("h.c.{t}.0.33.YWJj"),
        format!("h.c.{t}.0.0.YWJj"),
        format!("h.c.{t}.0.1."),
        format!("h.c.{t}.0.1.YWJj="),
        format!("h.c.{t}.0.1.YWJj.YWJj"),
        "h.c.AQ.0.1.YWJj".to_string(),
        format!("h.c.{t}.0.1.{}", "A".repeat(3800)),
    ];
    json!({
        "objects": objects,
        "invalid_objects": invalid_objects,
        "invalid_lines": invalid_lines,
    })
}

fn gen_group_ids() -> Value {
    let bytes: Vec<u8> = (0..16).collect();
    let valid = [
        hex(&bytes),
        hex(&[0xff; 16]),
        "8c2f0a9e41d37b56e0f1a2b3c4d5e6f7".into(),
    ];
    let invalid = [
        ("uppercase", hex(&bytes).to_uppercase()),
        ("base64url", URL_SAFE_NO_PAD.encode(&bytes)),
        ("15 bytes", hex(&bytes[..15])),
        ("17 bytes", hex(&[0; 17])),
        ("odd length", hex(&bytes)[..31].to_string()),
        ("prefix", format!("0x{}", hex(&bytes))),
        ("leading space", format!(" {}", hex(&bytes))),
        ("trailing newline", format!("{}\n", hex(&bytes))),
        (
            "UUID form",
            format!(
                "{}-{}-{}-{}-{}",
                hex(&bytes[..4]),
                hex(&bytes[4..6]),
                hex(&bytes[6..8]),
                hex(&bytes[8..10]),
                hex(&bytes[10..])
            ),
        ),
        ("empty", String::new()),
    ]
    .map(|(why, id)| json!({"why": why, "id": id}));
    json!({"valid": valid, "invalid": invalid})
}

fn gen_files() -> Value {
    let key: [u8; 32] = core::array::from_fn(|i| i as u8);
    let nonce: [u8; 12] = core::array::from_fn(|i| 0xa0 + i as u8);
    let dashes = [0xfb; 32];
    let long: Vec<u8> = (0..1000u32).map(|i| (i * 7 % 251) as u8).collect();
    let mut valid = Vec::new();
    for (key, nonce, plain) in [
        (&key, &nonce, &b""[..]),
        (&key, &nonce, &b"hello, world"[..]),
        (&dashes, &[0; 12], &long[..]),
    ] {
        let s = crate::file::seal_with(key, nonce, plain).expect("small file");
        valid.push(json!({
            "plaintext": hex(plain),
            "key": s.key,
            "nonce": hex(nonce),
            "file": hex(&s.bytes),
            "sha256": s.sha256,
        }));
    }
    let good = crate::file::seal_with(&key, &nonce, b"hello, world").expect("small file");
    let empty = crate::file::seal_with(&key, &nonce, b"").expect("small file");
    let rehashed = |why: &str, file: &[u8]| {
        let sha256 = hex(&<sha2::Sha256 as sha2::Digest>::digest(file));
        json!({"why": why, "file": hex(file), "key": good.key, "sha256": sha256})
    };
    let flip = |i: usize| {
        let mut b = good.bytes.clone();
        b[i] ^= 1;
        b
    };
    let other = crate::file::seal_with(&dashes, &nonce, b"hello, world").expect("small file");
    let mut empty_bent = empty.bytes.clone();
    empty_bent[27] ^= 1;
    // The same 32 bytes, with the unused low bits of the last character set.
    let mut loose_key = good.key.clone();
    let last = loose_key.pop().expect("key text");
    let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let at = alphabet.find(last).expect("base64url");
    loose_key.push(alphabet.as_bytes()[at | 1] as char);
    let invalid = vec![
        rehashed("nonce changed", &flip(0)),
        rehashed("ciphertext changed", &flip(12)),
        rehashed("tag changed", &flip(good.bytes.len() - 1)),
        rehashed(
            "last byte of the tag cut off",
            &good.bytes[..good.bytes.len() - 1],
        ),
        rehashed("empty file, tag changed", &empty_bent),
        rehashed("shorter than nonce and tag", &good.bytes[..27]),
        json!({"why": "sha256 of another file", "file": hex(&good.bytes), "key": good.key, "sha256": other.sha256}),
        json!({"why": "sha256 in uppercase", "file": hex(&good.bytes), "key": good.key, "sha256": good.sha256.to_uppercase()}),
        json!({"why": "key of another file", "file": hex(&good.bytes), "key": other.key, "sha256": good.sha256}),
        json!({"why": "key of 31 bytes", "file": hex(&good.bytes), "key": URL_SAFE_NO_PAD.encode(&key[..31]), "sha256": good.sha256}),
        json!({"why": "key with non-zero trailing bits", "file": hex(&good.bytes), "key": loose_key, "sha256": good.sha256}),
        json!({"why": "sha256 of 63 digits", "file": hex(&good.bytes), "key": good.key, "sha256": good.sha256[..63]}),
        json!({"why": "key with padding", "file": hex(&good.bytes), "key": format!("{}=", good.key), "sha256": good.sha256}),
        json!({"why": "key in standard base64", "file": hex(&other.bytes), "key": STANDARD.encode(dashes).trim_end_matches('=').to_string(), "sha256": other.sha256}),
    ];
    json!({"valid": valid, "invalid": invalid})
}

fn gen_dm() -> Value {
    let mut alice = Device::create_account(MemoryStorage::new(), "alice").expect("alice");
    let mut bob = Device::create_account(MemoryStorage::new(), "bob").expect("bob");
    let mut dir = Directory::new();
    dir.register(&bob);
    dir.publish(&mut bob, NOW);
    let kps = bob.key_packages(1).expect("key package");
    let bob_state = hex(bob.export_state());
    let started = alice
        .start_dm("bob", &dir.claim("bob", kps), &None, NOW)
        .expect("start");
    let g = started.group_id.clone();
    let mut steps = vec![json!({
        "welcome": hex(&started.welcome),
        "group_id": hex(&g.0),
        "peer": "alice",
    })];
    let say = |alice: &mut Device<MemoryStorage>, text: &str| {
        let tags = alice
            .encrypt(&g, &Payload::text(text).expect("payload"))
            .expect("encrypt");
        json!({"message": tags, "account": "alice", "text": text})
    };
    steps.push(say(&mut alice, "hello from the native build"));
    steps.push(say(&mut alice, "ünïcödé ✓ 😀"));
    let wrong = say(&mut alice, "delivered under another account");
    steps.push(json!({"message": wrong["message"], "account": "mallory"}));
    steps.push(json!({"message": wrong["message"], "account": "alice", "text": "delivered under another account"}));
    let tampered = say(&mut alice, "tampered");
    let mut env = Envelope::parse(tampered["message"][0].as_str().expect("tag")).expect("parse");
    let n = env.mls_message.len();
    env.mls_message[n - 1] ^= 1;
    steps.push(json!({"message": [env.encode()], "account": "alice"}));
    let commit = alice.self_update(&g).expect("update");
    alice.confirm_commit(&g).expect("confirm");
    steps.push(json!({"commit": hex(&commit.commit), "epoch": commit.epoch + 1}));
    steps.push(say(&mut alice, "after a key update"));
    steps.push(say(
        &mut alice,
        &"a long message that needs parts. ".repeat(150),
    ));
    json!({"bob_state": bob_state, "steps": steps})
}

fn arr<const N: usize>(s: &str) -> R<[u8; N]> {
    unhex(s)?
        .try_into()
        .map_err(|_| format!("expected {N} bytes"))
}

fn passkey(v: &Value) -> R<usize> {
    check(str_field(v, "prf_input")? == crate::PRF_INPUT, || {
        "PRF input differs".into()
    })?;
    let mut n = 0;
    let wraps = v.get("wraps").ok_or("missing wraps")?;
    for case in list(wraps, "valid")? {
        let account = str_field(case, "account")?;
        let identity = AccountIdentity::from_seed(&unhex32(str_field(case, "identity_seed")?)?);
        let identity_key = unhex32(str_field(case, "identity_key")?)?;
        check(identity.public_key() == identity_key, || {
            "identity key differs".into()
        })?;
        let (credential_id, prf) = (
            unhex(str_field(case, "credential_id")?)?,
            unhex(str_field(case, "prf")?)?,
        );
        let wrap = unhex(str_field(case, "wrap")?)?;
        let sealed = PasskeyWrap::seal_raw(
            account,
            identity_key,
            &identity.seed(),
            &credential_id,
            &prf,
            arr(str_field(case, "salt")?)?,
            arr(str_field(case, "nonce")?)?,
        )
        .map_err(|e| e.to_string())?;
        check(sealed.to_bytes() == wrap, || {
            format!("wrap bytes differ for {account}")
        })?;
        let parsed = PasskeyWrap::from_bytes(&wrap).map_err(|e| e.to_string())?;
        check(parsed.credential_id == credential_id, || {
            "credential id differs".into()
        })?;
        let device =
            Device::create_from_passkey(MemoryStorage::new(), account, &wrap, &prf, identity_key)
                .map_err(|e| format!("create from passkey: {e}"))?;
        check(
            device.holds_identity() && device.identity_key() == Some(identity_key),
            || "the device does not hold the identity".into(),
        )?;
        n += 1;
    }
    for case in list(wraps, "invalid")? {
        let made = Device::create_from_passkey(
            MemoryStorage::new(),
            str_field(case, "account")?,
            &unhex(str_field(case, "wrap")?)?,
            &unhex(str_field(case, "prf")?)?,
            unhex32(str_field(case, "identity_key")?)?,
        );
        check(made.is_err(), || {
            format!("accepted: {}", str_field(case, "why").unwrap_or(""))
        })?;
        n += 1;
    }
    let records = v.get("records").ok_or("missing records")?;
    for case in list(records, "valid")? {
        let account = str_field(case, "account")?;
        let identity = AccountIdentity::from_seed(&unhex32(str_field(case, "identity_seed")?)?);
        let (counter, json) = (u64_field(case, "counter")?, str_field(case, "json")?);
        let record = unhex(str_field(case, "record")?)?;
        let sealed = AccountRecord::seal_with(
            &identity,
            account,
            counter,
            json,
            arr(str_field(case, "nonce")?)?,
        )
        .map_err(|e| e.to_string())?;
        check(sealed.to_bytes() == record, || "record bytes differ".into())?;
        let opened =
            open_record(&identity, account, counter, &record).map_err(|e| e.to_string())?;
        check(opened == (counter, json.to_owned()), || {
            "opened record differs".into()
        })?;
        n += 1;
    }
    for case in list(records, "invalid")? {
        let identity = AccountIdentity::from_seed(&unhex32(str_field(case, "identity_seed")?)?);
        let opened = open_record(
            &identity,
            str_field(case, "account")?,
            u64_field(case, "highest")?,
            &unhex(str_field(case, "record")?)?,
        );
        check(opened.is_err(), || {
            format!("opened: {}", str_field(case, "why").unwrap_or(""))
        })?;
        n += 1;
    }
    Ok(n)
}

fn handoff(v: &Value) -> R<usize> {
    let seed = unhex32(str_field(v, "recipient_seed")?)?;
    // A hand-off key opens one hand-off: a fresh copy for each.
    let fresh = || HandoffKey::from_seed(&seed).map_err(|e| e.to_string());
    let public = fresh()?.public_key();
    check(hex(&public) == str_field(v, "public_key")?, || {
        "public key differs".into()
    })?;
    let mut n = 0;
    for case in list(v, "valid")? {
        let (credential_id, prf) = (
            unhex(str_field(case, "credential_id")?)?,
            unhex(str_field(case, "prf")?)?,
        );
        let opened = fresh()?
            .open(&unhex(str_field(case, "sealed")?)?)
            .map_err(|e| e.to_string())?;
        check(
            opened.credential_id == credential_id && opened.prf().as_slice() == prf,
            || "opened hand-off differs".into(),
        )?;
        // This build seals too, and the other key opens it.
        let again =
            crate::seal_handoff(&public, &credential_id, &prf).map_err(|e| e.to_string())?;
        let reopened = fresh()?.open(&again).map_err(|e| e.to_string())?;
        check(reopened == opened, || "resealed hand-off differs".into())?;
        n += 1;
    }
    for case in list(v, "invalid")? {
        check(
            fresh()?.open(&unhex(str_field(case, "sealed")?)?).is_err(),
            || format!("opened: {}", str_field(case, "why").unwrap_or("")),
        )?;
        n += 1;
    }
    let auth = v.get("authenticated").ok_or("missing authenticated")?;
    let secret = unhex(str_field(auth, "secret")?)?;
    for case in list(auth, "valid")? {
        let (credential_id, prf) = (
            unhex(str_field(case, "credential_id")?)?,
            unhex(str_field(case, "prf")?)?,
        );
        let sealed = unhex(str_field(case, "sealed")?)?;
        let opened = fresh()?
            .open_with_secret(&sealed, &secret, &credential_id)
            .map_err(|e| e.to_string())?;
        check(
            opened.credential_id == credential_id && opened.prf().as_slice() == prf,
            || "opened authenticated hand-off differs".into(),
        )?;
        // It opens a wrap like any hand-off.
        let plain = fresh()?.open(&sealed).map_err(|e| e.to_string())?;
        check(plain.prf().as_slice() == prf, || {
            "authenticated hand-off opens differently".into()
        })?;
        let again = crate::seal_handoff_with_secret(&public, &credential_id, &prf, &secret)
            .map_err(|e| e.to_string())?;
        let reopened = fresh()?
            .open_with_secret(&again, &secret, &credential_id)
            .map_err(|e| e.to_string())?;
        check(
            reopened.credential_id == credential_id && reopened.prf().as_slice() == prf,
            || "resealed authenticated hand-off differs".into(),
        )?;
        n += 1;
    }
    for case in list(auth, "invalid")? {
        let opened = fresh()?.open_with_secret(
            &unhex(str_field(case, "sealed")?)?,
            &unhex(str_field(case, "secret")?)?,
            &unhex(str_field(case, "credential_id")?)?,
        );
        check(opened.is_err(), || {
            format!("opened: {}", str_field(case, "why").unwrap_or(""))
        })?;
        n += 1;
    }
    let ident = v.get("identity").ok_or("missing identity")?;
    let identity = AccountIdentity::from_seed(&unhex32(str_field(ident, "identity_seed")?)?);
    let device = DeviceKey::from_seed(&unhex32(str_field(ident, "device_seed")?)?);
    for case in list(ident, "valid")? {
        let sealed = unhex(str_field(case, "sealed")?)?;
        let opened =
            open_identity(&device, &identity.public_key(), &sealed).map_err(|e| e.to_string())?;
        check(opened.public_key() == identity.public_key(), || {
            "opened identity differs".into()
        })?;
        let again = seal_identity(&identity, &device.public_key()).map_err(|e| e.to_string())?;
        open_identity(&device, &identity.public_key(), &again).map_err(|e| e.to_string())?;
        n += 1;
    }
    for case in list(ident, "invalid")? {
        let opened = open_identity(
            &device,
            &unhex32(str_field(case, "identity_key")?)?,
            &unhex(str_field(case, "sealed")?)?,
        );
        check(opened.is_err(), || {
            format!("opened: {}", str_field(case, "why").unwrap_or(""))
        })?;
        n += 1;
    }
    Ok(n)
}

/// Opens two devices' state that the version 2 core saved (format 2), uses
/// both groups, and adds a device with a passkey from the old first device.
fn state_v2(v: &Value) -> R<usize> {
    let open = |k: &str| -> R<Device<MemoryStorage>> {
        Device::open(MemoryStorage::with_state(unhex(str_field(v, k)?)?)).map_err(|e| e.to_string())
    };
    let (mut alice, mut bob) = (open("alice_state")?, open("bob_state")?);
    check(alice.holds_identity(), || "alice lost the identity".into())?;
    let mut n = 0;
    for k in ["dm", "group"] {
        let g = GroupIdBytes::from_hex(str_field(v, k)?).map_err(|e| e.to_string())?;
        let tags = alice
            .encrypt(
                &g,
                &Payload::text("after the upgrade").map_err(|e| e.to_string())?,
            )
            .map_err(|e| format!("{k}: {e}"))?;
        let r = bob
            .receive(&tags[0], "alice")
            .map_err(|e| format!("{k}: {e}"))?;
        check(
            received_text(&r).as_deref() == Some("after the upgrade"),
            || format!("{k}: {r:?}"),
        )?;
        n += 1;
    }
    let prf = [9u8; 32];
    let wrap = alice
        .seal_passkey_wrap(b"credential", &prf)
        .map_err(|e| e.to_string())?;
    let laptop = Device::create_from_passkey(
        MemoryStorage::new(),
        "alice",
        &wrap,
        &prf,
        alice.identity_key().ok_or("no identity key")?,
    )
    .map_err(|e| e.to_string())?;
    // The list Alice checked carried over without its devices: a directory
    // that leaves it out withholds it, and she signs nothing.
    let mut dir = Directory::new();
    dir.register(&alice);
    dir.register(&laptop);
    let step = alice
        .next_device_list(&dir.entry("alice"), NOW)
        .map_err(|e| e.to_string())?;
    check(step == ListStep::Held(ListRefused::Withheld), || {
        format!("the device list did not carry over: {step:?}")
    })?;
    let record = alice.seal_account_record("{}").map_err(|e| e.to_string())?;
    check(
        AccountRecord::from_bytes(&record)
            .map_err(|e| e.to_string())?
            .counter
            == 1,
        || "first record counter".into(),
    )?;
    Ok(n + 1)
}

/// Opens two devices' state that the version 3 core saved (format 3), uses
/// both conversations, and checks that the device lists they recorded
/// without their devices are filled in when the same list is checked again.
fn state_v3(v: &Value) -> R<usize> {
    let open = |k: &str| -> R<Device<MemoryStorage>> {
        Device::open(MemoryStorage::with_state(unhex(str_field(v, k)?)?)).map_err(|e| e.to_string())
    };
    let (mut alice, mut bob) = (open("alice_state")?, open("bob_state")?);
    let mut n = 0;
    for k in ["dm", "group"] {
        let g = GroupIdBytes::from_hex(str_field(v, k)?).map_err(|e| e.to_string())?;
        let tags = alice
            .encrypt(&g, &Payload::text("format 4").map_err(|e| e.to_string())?)
            .map_err(|e| format!("{k}: {e}"))?;
        let r = bob
            .receive(&tags[0], "alice")
            .map_err(|e| format!("{k}: {e}"))?;
        check(received_text(&r).as_deref() == Some("format 4"), || {
            format!("{k}: {r:?}")
        })?;
        n += 1;
    }
    let group = GroupIdBytes::from_hex(str_field(v, "group")?).map_err(|e| e.to_string())?;
    let list = unhex(str_field(v, "alice_list")?)?;
    // Bob recorded Alice's list without its devices: he removes nothing on
    // it until he checks it again.
    check(
        matches!(
            bob.remove_unlisted(&group, "alice"),
            Err(crate::Error::State(_))
        ),
        || "a list without devices was acted on".into(),
    )?;
    let answer = AccountAnswer {
        device_list: Some(list.clone()),
        ..AccountAnswer::default()
    };
    let seen = bob
        .admit("alice", &Some(answer), NOW)
        .map_err(|e| e.to_string())?;
    check(
        matches!(seen.list, ListState::Checked { counter: 1 }) && seen.devices.len() == 2,
        || format!("bob's view of the same list: {seen:?}"),
    )?;
    // The record now has the devices, and removing acts on them.
    let recorded = bob.trust().device_list("alice").map(|l| l.devices.len());
    check(recorded == Some(2), || {
        format!("the recorded list was not filled in: {recorded:?}")
    })?;
    check(
        matches!(
            bob.remove_unlisted(&group, "alice"),
            Err(crate::Error::Membership(_))
        ),
        || "removing did not read the filled-in list".into(),
    )?;
    // Alice created the account and recorded her own list: it is current,
    // and her laptop stays on it.
    let own = AccountAnswer {
        identity_key: alice.identity_key().map(|k| k.to_vec()),
        device_list: Some(list),
        key_packages: Vec::new(),
        certificates: vec![
            unhex(str_field(v, "alice_certificate")?)?,
            unhex(str_field(v, "laptop_certificate")?)?,
        ],
    };
    let step = alice
        .next_device_list(&Some(own), NOW)
        .map_err(|e| e.to_string())?;
    check(step == ListStep::Current, || {
        format!("alice's own list after the upgrade: {step:?}")
    })?;
    check(alice.export_state()[0] == 4, || "saved as format 4".into())?;
    Ok(n + 2)
}

fn gen_passkey() -> Value {
    let alice = AccountIdentity::from_seed(&[1; 32]);
    let bob = AccountIdentity::from_seed(&[2; 32]);
    let prf: [u8; 32] = core::array::from_fn(|i| 0x40 + i as u8);
    let salt: [u8; 32] = core::array::from_fn(|i| 0x80 + i as u8);
    let nonce: [u8; 12] = core::array::from_fn(|i| 0xc0 + i as u8);
    let credential = b"\x01credential-id\xff".to_vec();
    let long_credential: Vec<u8> = (0..1023u32).map(|i| (i % 251) as u8).collect();
    let mut valid = Vec::new();
    for (identity, account, credential_id) in [
        (&alice, "alice", &credential),
        (&bob, "bob", &long_credential),
        (&alice, "ñandú", &vec![0x00]),
    ] {
        let wrap = PasskeyWrap::seal_raw(
            account,
            identity.public_key(),
            &identity.seed(),
            credential_id,
            &prf,
            salt,
            nonce,
        )
        .expect("valid");
        valid.push(json!({
            "account": account,
            "identity_seed": hex(identity.seed().as_ref()),
            "identity_key": hex(&identity.public_key()),
            "credential_id": hex(credential_id),
            "prf": hex(&prf),
            "salt": hex(&salt),
            "nonce": hex(&nonce),
            "wrap": hex(&wrap.to_bytes()),
        }));
    }
    let good = PasskeyWrap::seal_raw(
        "alice",
        alice.public_key(),
        &alice.seed(),
        &credential,
        &prf,
        salt,
        nonce,
    )
    .expect("valid")
    .to_bytes();
    let key = hex(&alice.public_key());
    let flip = |i: usize| {
        let mut b = good.clone();
        b[i] ^= 1;
        b
    };
    let wrap_case = |why: &str, account: &str, wrap: &[u8], prf: &[u8], identity_key: &str| json!({"why": why, "account": account, "wrap": hex(wrap), "prf": hex(prf), "identity_key": identity_key});
    // Offsets: version 0, account 1..7, key 7..39, credential 39..56,
    // salt 56..88, nonce 88..100, sealed seed and tag 100..148.
    let mismatched = PasskeyWrap::seal_raw(
        "alice",
        bob.public_key(),
        &alice.seed(),
        &credential,
        &prf,
        salt,
        nonce,
    )
    .expect("valid")
    .to_bytes();
    let mut empty_credential = good[..39].to_vec();
    empty_credential.extend_from_slice(&[0, 0]);
    empty_credential.extend_from_slice(&good[56..]);
    let mut trailing = good.clone();
    trailing.push(0);
    let mut other_prf = prf;
    other_prf[31] ^= 1;
    let wrap_invalid = vec![
        wrap_case("another PRF output", "alice", &good, &other_prf, &key),
        wrap_case("a PRF output of 31 bytes", "alice", &good, &prf[..31], &key),
        wrap_case("account changed", "alicd", &flip(6), &prf, &key),
        wrap_case("credential id changed", "alice", &flip(45), &prf, &key),
        wrap_case("salt changed", "alice", &flip(60), &prf, &key),
        wrap_case("nonce changed", "alice", &flip(90), &prf, &key),
        wrap_case("sealed seed changed", "alice", &flip(110), &prf, &key),
        wrap_case("tag changed", "alice", &flip(good.len() - 1), &prf, &key),
        wrap_case(
            "tag cut short",
            "alice",
            &good[..good.len() - 1],
            &prf,
            &key,
        ),
        wrap_case("trailing bytes", "alice", &trailing, &prf, &key),
        wrap_case(
            "unknown version",
            "alice",
            &{
                let mut b = good.clone();
                b[0] = 2;
                b
            },
            &prf,
            &key,
        ),
        wrap_case(
            "empty credential id",
            "alice",
            &empty_credential,
            &prf,
            &key,
        ),
        wrap_case(
            "the seed does not match the key it names",
            "alice",
            &mismatched,
            &prf,
            &hex(&bob.public_key()),
        ),
        wrap_case("the wrap of another account", "bob", &good, &prf, &key),
        wrap_case(
            "an identity from before a fresh start",
            "alice",
            &good,
            &prf,
            &hex(&bob.public_key()),
        ),
    ];

    let json1 = r#"{"verified":[{"account":"bob","identityKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}],"conversations":[],"devices":[{"deviceId":"00112233445566778899aabbccddeeff","added":"passkey","passkey":"YubiKey","at":1795841882000}]}"#;
    let mut record_valid = Vec::new();
    for (counter, json) in [(1u64, json1), (crate::MAX_RECORD_COUNTER, "{}")] {
        let record =
            AccountRecord::seal_with(&alice, "alice", counter, json, nonce).expect("valid");
        record_valid.push(json!({
            "account": "alice",
            "identity_seed": hex(alice.seed().as_ref()),
            "counter": counter,
            "nonce": hex(&nonce),
            "json": json,
            "record": hex(&record.to_bytes()),
        }));
    }
    let record = AccountRecord::seal_with(&alice, "alice", 5, json1, nonce)
        .expect("valid")
        .to_bytes();
    let seed = hex(alice.seed().as_ref());
    let flip_record = |i: usize| {
        let mut b = record.clone();
        b[i] ^= 1;
        b
    };
    let record_case = |why: &str,
                       account: &str,
                       identity_seed: &str,
                       highest: u64,
                       record: &[u8]| {
        json!({"why": why, "account": account, "identity_seed": identity_seed, "highest": highest, "record": hex(record)})
    };
    let not_object = AccountRecord::seal_raw(&alice, "alice", 5, b"[]", nonce)
        .expect("valid")
        .to_bytes();
    let not_utf8 = AccountRecord::seal_raw(&alice, "alice", 5, b"{\"a\":\"\xff\"}", nonce)
        .expect("valid")
        .to_bytes();
    let mut over = record.clone();
    over[39..47].copy_from_slice(&(crate::MAX_RECORD_COUNTER + 1).to_be_bytes());
    let mut record_trailing = record.clone();
    record_trailing.push(0);
    // Offsets: version 0, account 1..7, key 7..39, counter 39..47, nonce
    // 47..59, length 59..62, sealed JSON and tag from 62.
    let record_invalid = vec![
        record_case("counter changed", "alice", &seed, 0, &flip_record(46)),
        record_case("account changed", "alicd", &seed, 0, &flip_record(6)),
        record_case("nonce changed", "alice", &seed, 0, &flip_record(50)),
        record_case("sealed JSON changed", "alice", &seed, 0, &flip_record(70)),
        record_case(
            "tag changed",
            "alice",
            &seed,
            0,
            &flip_record(record.len() - 1),
        ),
        record_case("below the highest counter seen", "alice", &seed, 6, &record),
        record_case("the record of another account", "bob", &seed, 0, &record),
        record_case(
            "another identity key",
            "alice",
            &hex(bob.seed().as_ref()),
            0,
            &record,
        ),
        record_case("trailing bytes", "alice", &seed, 0, &record_trailing),
        record_case("truncated", "alice", &seed, 0, &record[..record.len() - 1]),
        record_case("not a JSON object", "alice", &seed, 0, &not_object),
        record_case("not UTF-8", "alice", &seed, 0, &not_utf8),
        record_case("counter above 2^53 - 1", "alice", &seed, 0, &over),
    ];
    json!({
        "prf_input": crate::PRF_INPUT,
        "wraps": {"valid": valid, "invalid": wrap_invalid},
        "records": {"valid": record_valid, "invalid": record_invalid},
    })
}

fn gen_handoff() -> Value {
    let seed: [u8; 32] = core::array::from_fn(|i| 0x10 + i as u8);
    let key = HandoffKey::from_seed(&seed).expect("key");
    let prf: [u8; 32] = core::array::from_fn(|i| 0x40 + i as u8);
    let long_credential: Vec<u8> = (0..1023u32).map(|i| (i % 251) as u8).collect();
    let mut valid = Vec::new();
    for credential_id in [&b"\x01credential-id\xff"[..], &long_credential] {
        let sealed = crate::seal_handoff(&key.public_key(), credential_id, &prf).expect("seal");
        valid.push(json!({
            "credential_id": hex(credential_id),
            "prf": hex(&prf),
            "sealed": hex(&sealed),
        }));
    }
    let good = crate::seal_handoff(&key.public_key(), b"credential", &prf).expect("seal");
    let flip = |i: usize| {
        let mut b = good.clone();
        b[i] ^= 1;
        b
    };
    let other = HandoffKey::from_seed(&[0xee; 32]).expect("key");
    let elsewhere = crate::seal_handoff(&other.public_key(), b"credential", &prf).expect("seal");
    let mut trailing = good.clone();
    trailing.push(0);
    let mut version = good.clone();
    version[0] = 3;
    let mut relabelled = good.clone();
    relabelled[0] = crate::AUTHENTICATED_HANDOFF_VERSION;
    let secret: [u8; 32] = core::array::from_fn(|i| 0x80 + i as u8);
    let authenticated =
        crate::seal_handoff_with_secret(&key.public_key(), b"credential", &prf, &secret)
            .expect("seal");
    let mut downgraded = authenticated.clone();
    downgraded[0] = crate::PASSKEY_VERSION;
    // Version 2 content: PRF output, credential ID, secret.
    let content = |tail: &[u8]| {
        let mut c = prf.to_vec();
        c.extend_from_slice(&10u16.to_be_bytes());
        c.extend_from_slice(b"credential");
        c.extend_from_slice(tail);
        c
    };
    let seal_v2 = |plain: &[u8]| {
        crate::passkey::seal_handoff_raw(
            crate::AUTHENTICATED_HANDOFF_VERSION,
            &key.public_key(),
            plain,
        )
        .expect("seal")
    };
    let no_secret = seal_v2(&content(&[]));
    // Content of the right shape for the other version, sealed under one
    // version and relabelled as the other: only the associated data tells.
    let mut v2_shape_as_v1 = crate::passkey::seal_handoff_raw(
        crate::PASSKEY_VERSION,
        &key.public_key(),
        &content(&secret),
    )
    .expect("seal");
    v2_shape_as_v1[0] = crate::AUTHENTICATED_HANDOFF_VERSION;
    let mut v1_shape_as_v2 = seal_v2(&content(&[]));
    v1_shape_as_v2[0] = crate::PASSKEY_VERSION;
    let after_secret = seal_v2(&content(&[&secret[..], &[0]].concat()));
    let case = |why: &str, sealed: &[u8]| json!({"why": why, "sealed": hex(sealed)});
    // Offsets: version 0, KEM output 1..33, length 33..35, ciphertext from 35.
    let invalid = vec![
        case("KEM output changed", &flip(5)),
        case("ciphertext changed", &flip(40)),
        case("tag changed", &flip(good.len() - 1)),
        case("truncated", &good[..good.len() - 1]),
        case("trailing bytes", &trailing),
        case("unknown version", &version),
        case("version 1 relabelled as 2", &relabelled),
        case("version 2 relabelled as 1", &downgraded),
        case(
            "version 1 content sealed as version 2, relabelled as 1",
            &v1_shape_as_v2,
        ),
        case("version 2 content without its secret", &no_secret),
        case(
            "version 2 content with bytes after its secret",
            &after_secret,
        ),
        case("sealed to another key", &elsewhere),
        case(
            "empty credential id",
            &crate::passkey::seal_handoff_raw(crate::PASSKEY_VERSION, &key.public_key(), &{
                let mut c = prf.to_vec();
                c.extend_from_slice(&[0, 0]);
                c
            })
            .expect("seal"),
        ),
        case(
            "credential id of 1024 bytes",
            &crate::passkey::seal_handoff_raw(crate::PASSKEY_VERSION, &key.public_key(), &{
                let mut c = prf.to_vec();
                c.extend_from_slice(&1024u16.to_be_bytes());
                c.extend(core::iter::repeat_n(7u8, 1024));
                c
            })
            .expect("seal"),
        ),
    ];
    let identity = AccountIdentity::from_seed(&[1; 32]);
    let device_seed: [u8; 32] = core::array::from_fn(|i| 0x60 + i as u8);
    let device = DeviceKey::from_seed(&device_seed);
    let handover = seal_identity(&identity, &device.public_key()).expect("seal");
    let other_device = DeviceKey::from_seed(&[0xdd; 32]);
    let elsewhere = seal_identity(&identity, &other_device.public_key()).expect("seal");
    let bent = |i: usize| {
        let mut b = handover.clone();
        b[i] ^= 1;
        b
    };
    let ident_case = |why: &str, sealed: &[u8], identity_key: [u8; 32]| json!({"why": why, "sealed": hex(sealed), "identity_key": hex(&identity_key)});
    let right = identity.public_key();
    let wrong = AccountIdentity::from_seed(&[2; 32]).public_key();
    // Offsets: version 0, KEM output 1..33, sealed seed and tag 33..81.
    let identity_invalid = vec![
        ident_case("KEM output changed", &bent(5), right),
        ident_case("sealed seed changed", &bent(40), right),
        ident_case("tag changed", &bent(80), right),
        ident_case("truncated", &handover[..80], right),
        ident_case("sealed to another device", &elsewhere, right),
        ident_case("another identity key expected", &handover, wrong),
        ident_case("trailing bytes", &[&handover[..], &[0]].concat(), right),
        ident_case(
            "unknown version",
            &[&[2u8][..], &handover[1..]].concat(),
            right,
        ),
        ident_case(
            "the seed is not of the identity key it names",
            &crate::passkey::seal_identity_raw(&[2; 32], &right, &device.public_key())
                .expect("seal"),
            right,
        ),
    ];
    let mut authenticated_valid = Vec::new();
    for credential_id in [&b"\x01credential-id\xff"[..], &long_credential] {
        let sealed =
            crate::seal_handoff_with_secret(&key.public_key(), credential_id, &prf, &secret)
                .expect("seal");
        authenticated_valid.push(json!({
            "credential_id": hex(credential_id),
            "prf": hex(&prf),
            "sealed": hex(&sealed),
        }));
    }
    let mut other_secret = secret;
    other_secret[31] ^= 1;
    let bend = |i: usize| {
        let mut b = authenticated.clone();
        b[i] ^= 1;
        b
    };
    let elsewhere =
        crate::seal_handoff_with_secret(&other.public_key(), b"credential", &prf, &secret)
            .expect("seal");
    let expected = b"credential";
    let with = |why: &str, sealed: &[u8], secret: &[u8], credential_id: &[u8]| {
        json!({"why": why, "sealed": hex(sealed), "secret": hex(secret),
               "credential_id": hex(credential_id)})
    };
    // Offsets as above; the secret is the last 32 bytes of the content.
    let authenticated_invalid = vec![
        with("another secret", &authenticated, &other_secret, expected),
        with(
            "a secret of 31 bytes",
            &authenticated,
            &secret[..31],
            expected,
        ),
        with(
            "another passkey than the one turned on",
            &authenticated,
            &secret,
            b"credentiaL",
        ),
        with(
            "a version 1 hand-off, without a secret",
            &good,
            &secret,
            expected,
        ),
        with("version 1 relabelled as 2", &relabelled, &secret, expected),
        with(
            "version 2 content sealed as version 1, relabelled as 2",
            &v2_shape_as_v1,
            &secret,
            expected,
        ),
        with(
            "version 2 content without its secret",
            &no_secret,
            &secret,
            expected,
        ),
        with("bytes after the secret", &after_secret, &secret, expected),
        with("ciphertext changed", &bend(40), &secret, expected),
        with(
            "tag changed",
            &bend(authenticated.len() - 1),
            &secret,
            expected,
        ),
        with("sealed to another key", &elsewhere, &secret, expected),
    ];
    json!({
        "recipient_seed": hex(&seed),
        "public_key": hex(&key.public_key()),
        "valid": valid,
        "invalid": invalid,
        "authenticated": {
            "secret": hex(&secret),
            "valid": authenticated_valid,
            "invalid": authenticated_invalid,
        },
        "identity": {
            "identity_seed": hex(identity.seed().as_ref()),
            "device_seed": hex(&device_seed),
            "valid": [{"sealed": hex(&handover)}],
            "invalid": identity_invalid,
        },
    })
}

/// Admission vectors: from a pin and the lists checked before, what an
/// answer's identity key and device list make of the account's list
/// (`docs/wire.md` 7.4.5). Every reason a list is refused, first contact,
/// and the lists that check.
fn admission(v: &Value) -> R<usize> {
    let mut n = 0;
    for case in list(v, "cases")? {
        let why = str_field(case, "why")?;
        let account = str_field(case, "account")?;
        let mut alice =
            Device::create_account(MemoryStorage::new(), "alice").map_err(|e| e.to_string())?;
        if let Some(pin) = case.get("pin").and_then(Value::as_str) {
            alice
                .pin_identity(account, unhex32(pin)?)
                .map_err(|e| format!("{why}: pin: {e}"))?;
        }
        for before in list(case, "before")? {
            let answer = AccountAnswer {
                device_list: Some(unhex(before.as_str().ok_or("lists are hex")?)?),
                ..AccountAnswer::default()
            };
            let a = alice
                .admit(account, &Some(answer), NOW)
                .map_err(|e| format!("{why}: before: {e}"))?;
            check(matches!(a.list, ListState::Checked { .. }), || {
                format!("{why}: a list before did not check: {:?}", a.list)
            })?;
        }
        let answer = match case.get("answer") {
            Some(Value::Null) | None => None,
            Some(a) => {
                let field = |k: &str| a.get(k).and_then(Value::as_str).map(unhex).transpose();
                Some(AccountAnswer {
                    identity_key: field("identity_key")?,
                    device_list: field("device_list")?,
                    ..AccountAnswer::default()
                })
            }
        };
        let got = alice
            .admit(account, &answer, NOW)
            .map_err(|e| format!("{why}: {e}"))?;
        let state = match got.list {
            ListState::Checked { counter } => format!("checked:{counter}"),
            ListState::NeverPublished => "never-published".to_string(),
            ListState::Refused(r) => format!("refused:{}", r.as_str()),
        };
        let expected = str_field(case, "list")?;
        check(state == expected, || {
            format!("{why}: {state} != {expected}")
        })?;
        let devices: Vec<String> = got.devices.iter().map(|d| d.to_hex()).collect();
        let want: Vec<String> = list(case, "devices")?
            .iter()
            .map(|d| d.as_str().unwrap_or_default().to_string())
            .collect();
        check(devices == want, || format!("{why}: devices {devices:?}"))?;
        n += 1;
    }
    Ok(n + own_lists(v)?)
}

/// The own-list cases: a device added to the account with a passkey, with
/// or without the list its approver handed over (the anchor), and what it
/// makes of the list its directory shows (`docs/wire.md` 3.3).
fn own_lists(v: &Value) -> R<usize> {
    let own = v.get("own").ok_or("missing own")?;
    let wrap = unhex(str_field(own, "wrap")?)?;
    let prf = unhex(str_field(own, "prf")?)?;
    let identity_key = unhex32(str_field(own, "identity_key")?)?;
    let mut n = 0;
    for case in list(own, "cases")? {
        let why = str_field(case, "why")?;
        let mut device =
            Device::create_from_passkey(MemoryStorage::new(), "alice", &wrap, &prf, identity_key)
                .map_err(|e| format!("{why}: {e}"))?;
        if let Some(anchor) = case.get("anchor").and_then(Value::as_str) {
            let anchored = device.anchor_device_list(&unhex(anchor)?).is_ok();
            let refused = case.get("anchor_refused").and_then(Value::as_bool) == Some(true);
            check(anchored != refused, || {
                format!(
                    "{why}: anchoring {}",
                    if anchored { "took" } else { "refused" }
                )
            })?;
        }
        let certificate = device.certificate().ok_or("no certificate")?.to_bytes();
        let answer = AccountAnswer {
            identity_key: Some(identity_key.to_vec()),
            device_list: case
                .get("device_list")
                .and_then(Value::as_str)
                .map(unhex)
                .transpose()?,
            key_packages: Vec::new(),
            certificates: vec![certificate],
        };
        let step = match device
            .next_device_list(&Some(answer), NOW)
            .map_err(|e| format!("{why}: {e}"))?
        {
            ListStep::Publish { counter, .. } => format!("publish:{counter}"),
            ListStep::Current => "current".into(),
            ListStep::SignedOut => "signed-out".into(),
            ListStep::Held(r) => format!("held:{}", r.as_str()),
            ListStep::NotYet => "not-yet".into(),
        };
        let expected = str_field(case, "step")?;
        check(step == expected, || format!("{why}: {step} != {expected}"))?;
        n += 1;
    }
    Ok(n)
}

fn gen_admission() -> Value {
    let bob = AccountIdentity::from_seed(&[0x21; 32]);
    let carol = AccountIdentity::from_seed(&[0x22; 32]);
    let fresh = AccountIdentity::from_seed(&[0x23; 32]);
    let ids =
        |seeds: &[u8]| -> Vec<DeviceId> { seeds.iter().map(|s| DeviceId([*s; 16])).collect() };
    let sign = |identity: &AccountIdentity, account: &str, counter: u64, seeds: &[u8]| {
        hex(&DeviceList::sign(identity, account, counter, &ids(seeds))
            .expect("list")
            .to_bytes())
    };
    let l2 = sign(&bob, "bob", 2, &[0xb1, 0xb2]);
    let l3 = sign(&bob, "bob", 3, &[0xb1]);
    let l2_other = sign(&bob, "bob", 2, &[0xb1, 0xb3]);
    let carols = sign(&carol, "carol", 5, &[0xc1]);
    let by_fresh = sign(&fresh, "bob", 4, &[0xd1]);
    let mut bent = unhex(&l2).expect("hex");
    let last = bent.len() - 1;
    bent[last] ^= 1;
    let bob_key = hex(&bob.public_key());
    let fresh_key = hex(&fresh.public_key());
    let devices = |seeds: &[u8]| -> Vec<String> { ids(seeds).iter().map(|d| d.to_hex()).collect() };
    let none: Vec<String> = Vec::new();
    let case = |why: &str,
                pin: Option<&str>,
                before: &[&str],
                answer: Value,
                list: &str,
                devices: &[String]| {
        json!({
            "why": why,
            "account": "bob",
            "pin": pin,
            "before": before,
            "answer": answer,
            "list": list,
            "devices": devices,
        })
    };
    let cases = vec![
        case(
            "first contact: the list checks under the key it names, and is pinned",
            None,
            &[],
            json!({"identity_key": bob_key, "device_list": l2}),
            "checked:2",
            &devices(&[0xb1, 0xb2]),
        ),
        case(
            "first contact without an identity key in the answer",
            None,
            &[],
            json!({"device_list": l2}),
            "checked:2",
            &devices(&[0xb1, 0xb2]),
        ),
        case(
            "the list checked before, again",
            Some(&bob_key),
            &[&l2],
            json!({"identity_key": bob_key, "device_list": l2}),
            "checked:2",
            &devices(&[0xb1, 0xb2]),
        ),
        case(
            "a newer list",
            Some(&bob_key),
            &[&l2],
            json!({"identity_key": bob_key, "device_list": l3}),
            "checked:3",
            &devices(&[0xb1]),
        ),
        case(
            "the server did not answer",
            Some(&bob_key),
            &[&l2],
            Value::Null,
            "refused:unanswered",
            &none,
        ),
        case(
            "no list, and none checked before",
            Some(&bob_key),
            &[],
            json!({"identity_key": bob_key}),
            "never-published",
            &none,
        ),
        case(
            "no list, though one was checked before",
            Some(&bob_key),
            &[&l2],
            json!({"identity_key": bob_key}),
            "refused:withheld",
            &none,
        ),
        case(
            "a lower counter than the list checked",
            Some(&bob_key),
            &[&l3],
            json!({"identity_key": bob_key, "device_list": l2}),
            "refused:older",
            &none,
        ),
        case(
            "the counter of the list checked, other devices",
            Some(&bob_key),
            &[&l2],
            json!({"identity_key": bob_key, "device_list": l2_other}),
            "refused:conflicting",
            &none,
        ),
        case(
            "a valid list of another account",
            Some(&bob_key),
            &[],
            json!({"identity_key": bob_key, "device_list": carols}),
            "refused:other-account",
            &none,
        ),
        case(
            "a signature that does not verify",
            Some(&bob_key),
            &[],
            json!({"identity_key": bob_key, "device_list": hex(&bent)}),
            "refused:invalid",
            &none,
        ),
        case(
            "an identity key of 31 bytes",
            Some(&bob_key),
            &[],
            json!({"identity_key": &bob_key[..62], "device_list": l2}),
            "refused:invalid",
            &none,
        ),
        case(
            "a list signed by another identity key than the pinned one",
            Some(&bob_key),
            &[&l2],
            json!({"identity_key": bob_key, "device_list": by_fresh}),
            "refused:identity-changed",
            &none,
        ),
        case(
            "the directory presents another identity key than the pinned one",
            Some(&bob_key),
            &[],
            json!({"identity_key": fresh_key, "device_list": l2}),
            "refused:identity-changed",
            &none,
        ),
        case(
            "first contact, and the answer's keys disagree",
            None,
            &[],
            json!({"identity_key": fresh_key, "device_list": l2}),
            "refused:invalid",
            &none,
        ),
    ];
    json!({"cases": cases, "own": gen_own_lists()})
}

fn gen_own_lists() -> Value {
    let alice = AccountIdentity::from_seed(&[0x31; 32]);
    let other = AccountIdentity::from_seed(&[0x32; 32]);
    let bob = AccountIdentity::from_seed(&[0x33; 32]);
    let prf = [0x34; 32];
    let wrap = PasskeyWrap::seal_raw(
        "alice",
        alice.public_key(),
        &alice.seed(),
        b"credential",
        &prf,
        [0x35; 32],
        [0x36; 12],
    )
    .expect("wrap")
    .to_bytes();
    let ids =
        |seeds: &[u8]| -> Vec<DeviceId> { seeds.iter().map(|s| DeviceId([*s; 16])).collect() };
    let sign = |identity: &AccountIdentity, account: &str, counter: u64, seeds: &[u8]| {
        hex(&DeviceList::sign(identity, account, counter, &ids(seeds))
            .expect("list")
            .to_bytes())
    };
    // List 2 still names the device that list 3 signed out.
    let l2 = sign(&alice, "alice", 2, &[0xa1, 0xa2]);
    let l3 = sign(&alice, "alice", 3, &[0xa1]);
    let bobs = sign(&bob, "bob", 3, &[0xb1]);
    let by_other = sign(&other, "alice", 3, &[0xa1]);
    let case = |why: &str, anchor: Option<&str>, refused: bool, list: Option<&str>, step: &str| {
        json!({
            "why": why,
            "anchor": anchor,
            "anchor_refused": refused,
            "device_list": list,
            "step": step,
        })
    };
    let cases = vec![
        case(
            "anchored at list 3, shown the replayed list 2",
            Some(&l3),
            false,
            Some(&l2),
            "held:older",
        ),
        case(
            "anchored at list 3, shown list 3: it adds itself",
            Some(&l3),
            false,
            Some(&l3),
            "publish:4",
        ),
        case(
            "anchored at list 2, shown the newer list 3",
            Some(&l2),
            false,
            Some(&l3),
            "publish:4",
        ),
        case(
            "no anchor, shown a list that leaves it out",
            None,
            false,
            Some(&l2),
            "held:unanchored",
        ),
        case(
            "an anchor of another account is refused",
            Some(&bobs),
            true,
            Some(&l2),
            "held:unanchored",
        ),
        case(
            "an anchor under another identity key is refused",
            Some(&by_other),
            true,
            Some(&l3),
            "held:unanchored",
        ),
        case(
            "no anchor and no list: it signs only itself",
            None,
            false,
            None,
            "publish:1",
        ),
    ];
    json!({
        "wrap": hex(&wrap),
        "prf": hex(&prf),
        "identity_key": hex(&alice.public_key()),
        "cases": cases,
    })
}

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
use crate::{
    AccountIdentity, Admin, Body, CertificateRequest, Device, DeviceCertificate, DeviceId,
    DeviceKey, DeviceList, Envelope, GroupIdBytes, GroupSettings, MemoryStorage, Payload, Received,
    RejoinRequest, SecurityCode,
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

/// Writes every vector file's contents. The direct message transcript uses
/// fresh random keys each time; the rest is deterministic.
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
    let kps = bob.key_packages(1).expect("key package");
    let bob_state = hex(bob.export_state());
    let started = alice.start_dm("bob", &kps).expect("start");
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

//! Shared test vectors. The files under `test-vectors/` are checked by the
//! native tests and by the wasm tests with this same code, so both builds
//! must agree on every byte. `generate` writes them;
//! `cargo run -p ircord-e2ee --example generate-vectors --features test-vectors`
//! calls it.

use serde_json::{Value, json};

use crate::codec::hex;
use crate::{
    AccountIdentity, Body, CertificateRequest, Device, DeviceCertificate, DeviceId, DeviceKey,
    Envelope, GroupIdBytes, MemoryStorage, Payload, Received, SecurityCode,
};

/// The vector files, by name. `run` takes one of these names.
pub const FILES: &[&str] = &[
    "certificates",
    "envelopes",
    "payloads",
    "split",
    "security-codes",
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

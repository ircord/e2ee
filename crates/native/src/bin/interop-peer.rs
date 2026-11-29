//! A native device driven by JSON lines on stdin, one reply line per request
//! on stdout. `crates/wasm/interop/interop.mjs` runs it against the wasm
//! build to show that the two builds talk to each other. Bytes are hex.
//!
//! Requests: `{"op": "create", "account": ...}`, `key_packages {n}`,
//! `publish_list` (this device signs its account's list on top of the one
//! this peer keeps as the server would, and returns it), `start_dm {peer,
//! theirs}` and `admit {account, answer}`, where an answer is
//! `{identityKey, deviceList, keyPackages, certificates}` as it arrived
//! from a server (`null` for none), `join {welcome}`, `encrypt {group, text}`,
//! `receive {tag, account}`, `self_update {group}`, `confirm {group}`,
//! `process_commit {commit}`, `security_code {peer}`, `identity_key`,
//! `device` (`{account, deviceId}` of this device);
//! for passkeys `passkey_wrap {credential, prf}`, `account_record {json}`,
//! `seal_handoff {public_key, credential, prf, secret?}`, `handoff_key` (a
//! one-time key this peer keeps), `add_from_handoff {account, sealed, wrap,
//! identity_key}`, which adds a throwaway device from a wrap, and
//! `wrap_from_handoff {sealed, secret, credential}`, which seals this
//! device's wrap from a hand-off with a secret.
//! Replies are `{"ok": ...}` or `{"error": ..., "code": ...}`.

use std::io::{BufRead as _, Write as _};

use ircord_e2ee_native::{
    AccountAnswer, Body, Device, Error, Fetched, GroupIdBytes, HandoffKey, ListState, ListStep,
    MemoryStorage, Payload, Received, seal_handoff, seal_handoff_with_secret,
};
use serde_json::{Value, json};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Result<Vec<u8>, String> {
    let digit = |c: u8| match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        _ => Err("not lowercase hex".to_string()),
    };
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err("odd hex".into());
    }
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| Ok((digit(p[0])? << 4) | digit(p[1])?))
        .collect()
}

fn field<'a>(v: &'a Value, k: &str) -> Result<&'a str, String> {
    v.get(k)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing {k}"))
}

fn code(e: &Error) -> &'static str {
    match e {
        Error::IdentityChanged { .. } => "identity-changed",
        Error::SenderMismatch { .. } => "sender-mismatch",
        Error::Membership(_) => "membership",
        Error::Mls(_) => "mls",
        Error::Malformed { .. } => "malformed",
        Error::Passkey(_) => "passkey",
        Error::NotAdmitted(_) => "not-admitted",
        _ => "error",
    }
}

/// An answer as the wasm build passes it, with hex for bytes.
fn answer(v: Option<&Value>) -> Result<Fetched, String> {
    let Some(v) = v.filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let one = |k: &str| v.get(k).and_then(Value::as_str).map(unhex).transpose();
    let many = |k: &str| -> Result<Vec<Vec<u8>>, String> {
        v.get(k)
            .and_then(Value::as_array)
            .map_or(Ok(Vec::new()), |a| {
                a.iter().map(|x| unhex(x.as_str().unwrap_or(""))).collect()
            })
    };
    Ok(Some(AccountAnswer {
        identity_key: one("identityKey")?,
        device_list: one("deviceList")?,
        key_packages: many("keyPackages")?,
        certificates: many("certificates")?,
    }))
}

const NOW: u64 = 1_800_000_000_000;

fn key32(s: &str) -> Result<[u8; 32], String> {
    unhex(s)?
        .try_into()
        .map_err(|_| "expected 32 bytes".to_string())
}

fn handle(
    device: &mut Option<Device<MemoryStorage>>,
    handoff: &mut Option<HandoffKey>,
    list: &mut Option<Vec<u8>>,
    req: &Value,
) -> Result<Value, (String, &'static str)> {
    let op = field(req, "op").map_err(|e| (e, "request"))?;
    let bad = |e: String| (e, "request");
    let core = |e: Error| (e.to_string(), code(&e));
    if op == "create" {
        let account = field(req, "account").map_err(bad)?;
        *device = Some(Device::create_account(MemoryStorage::new(), account).map_err(core)?);
        return Ok(Value::Null);
    }
    let bytes = |k: &str| unhex(field(req, k).map_err(bad)?).map_err(bad);
    match op {
        "handoff_key" => {
            let key = HandoffKey::generate().map_err(core)?;
            let public = hex(&key.public_key());
            *handoff = Some(key);
            return Ok(json!(public));
        }
        "seal_handoff" => {
            let public = key32(field(req, "public_key").map_err(bad)?).map_err(bad)?;
            let (credential, prf) = (bytes("credential")?, bytes("prf")?);
            let sealed = match req.get("secret") {
                Some(_) => seal_handoff_with_secret(&public, &credential, &prf, &bytes("secret")?),
                None => seal_handoff(&public, &credential, &prf),
            };
            return Ok(json!(hex(&sealed.map_err(core)?)));
        }
        "add_from_handoff" => {
            let key = handoff
                .take()
                .ok_or(("no hand-off key yet".to_string(), "request"))?;
            let unlock = key.open(&bytes("sealed")?).map_err(core)?;
            let identity_key = key32(field(req, "identity_key").map_err(bad)?).map_err(bad)?;
            let added = Device::create_from_handoff(
                MemoryStorage::new(),
                field(req, "account").map_err(bad)?,
                &bytes("wrap")?,
                &unlock,
                identity_key,
            )
            .map_err(core)?;
            return Ok(json!({
                "credential": hex(&unlock.credential_id),
                "identityKey": hex(&added.identity_key().unwrap_or_default()),
                "holdsIdentity": added.holds_identity(),
            }));
        }
        _ => {}
    }
    let d = device
        .as_mut()
        .ok_or(("no device yet".to_string(), "request"))?;
    let group = || -> Result<GroupIdBytes, (String, &'static str)> {
        Ok(GroupIdBytes(
            unhex(field(req, "group").map_err(bad)?).map_err(bad)?,
        ))
    };
    Ok(match op {
        "identity_key" => json!(hex(&d.identity_key().unwrap_or_default())),
        "wrap_from_handoff" => {
            let key = handoff
                .take()
                .ok_or(("no hand-off key yet".to_string(), "request"))?;
            let unlock = key
                .open_with_secret(&bytes("sealed")?, &bytes("secret")?, &bytes("credential")?)
                .map_err(core)?;
            json!(hex(&d
                .seal_passkey_wrap_from_handoff(&unlock)
                .map_err(core)?))
        }
        "device" => json!({"account": d.account(), "deviceId": d.device_id().to_hex()}),
        "key_packages" => {
            let n = req.get("n").and_then(Value::as_u64).unwrap_or(1) as usize;
            let kps = d.key_packages(n).map_err(core)?;
            json!(kps.iter().map(|k| hex(k)).collect::<Vec<_>>())
        }
        "publish_list" => {
            let own = |d: &Device<MemoryStorage>, list: &Option<Vec<u8>>| {
                Some(AccountAnswer {
                    identity_key: d.identity_key().map(|k| k.to_vec()),
                    device_list: list.clone(),
                    key_packages: Vec::new(),
                    certificates: d.certificate().map(|c| c.to_bytes()).into_iter().collect(),
                })
            };
            let answer = own(d, list);
            if let ListStep::Publish { list: signed, .. } =
                d.next_device_list(&answer, NOW).map_err(core)?
            {
                *list = Some(signed);
                let answer = own(d, list);
                d.next_device_list(&answer, NOW).map_err(core)?;
            }
            json!(list.as_deref().map(hex))
        }
        "start_dm" => {
            let theirs = answer(req.get("theirs")).map_err(bad)?;
            let s = d
                .start_dm(field(req, "peer").map_err(bad)?, &theirs, &None, NOW)
                .map_err(core)?;
            json!({"group": hex(&s.group_id.0), "welcome": hex(&s.welcome)})
        }
        "admit" => {
            let a = answer(req.get("answer")).map_err(bad)?;
            let a = d
                .admit(field(req, "account").map_err(bad)?, &a, NOW)
                .map_err(core)?;
            let state = match a.list {
                ListState::Checked { counter } => format!("checked:{counter}"),
                ListState::NeverPublished => "never-published".into(),
                ListState::Refused(r) => format!("refused:{}", r.as_str()),
            };
            json!({
                "list": state,
                "devices": a.devices.iter().map(|d| d.to_hex()).collect::<Vec<_>>(),
                "ready": a.ready.iter().map(|d| d.to_hex()).collect::<Vec<_>>(),
            })
        }
        "join" => {
            let welcome = unhex(field(req, "welcome").map_err(bad)?).map_err(bad)?;
            let j = d.join_dm(&welcome).map_err(core)?;
            json!({"group": hex(&j.group_id.0), "peer": j.peer})
        }
        "encrypt" => {
            let payload = Payload::text(field(req, "text").map_err(bad)?).map_err(core)?;
            json!(d.encrypt(&group()?, &payload).map_err(core)?)
        }
        "receive" => {
            let r = d
                .receive(
                    field(req, "tag").map_err(bad)?,
                    field(req, "account").map_err(bad)?,
                )
                .map_err(core)?;
            match r {
                Received::Message {
                    payload:
                        Payload {
                            body: Body::Message { text, .. },
                            ..
                        },
                    sender,
                    ..
                } => json!({"kind": "message", "text": text, "sender": sender.account}),
                Received::Message { .. } => json!({"kind": "event"}),
                Received::Partial { have, of, .. } => {
                    json!({"kind": "partial", "have": have, "of": of})
                }
                Received::Own { .. } => json!({"kind": "own"}),
            }
        }
        "self_update" => {
            let c = d.self_update(&group()?).map_err(core)?;
            json!({"commit": hex(&c.commit), "epoch": c.epoch})
        }
        "confirm" => {
            d.confirm_commit(&group()?).map_err(core)?;
            Value::Null
        }
        "process_commit" => {
            let c = unhex(field(req, "commit").map_err(bad)?).map_err(bad)?;
            let a = d.process_commit(&c).map_err(core)?;
            json!({"epoch": a.epoch})
        }
        "passkey_wrap" => json!(hex(&d
            .seal_passkey_wrap(&bytes("credential")?, &bytes("prf")?)
            .map_err(core)?)),
        "account_record" => json!(hex(&d
            .seal_account_record(field(req, "json").map_err(bad)?)
            .map_err(core)?)),
        "security_code" => json!(
            d.security_code(field(req, "peer").map_err(bad)?)
                .map_err(core)?
                .digits()
        ),
        other => return Err((format!("unknown op {other}"), "request")),
    })
}

fn main() {
    let mut device = None;
    let mut handoff = None;
    let mut list = None;
    let stdin = std::io::stdin();
    let mut out = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<Value>(&line) {
            Ok(req) => match handle(&mut device, &mut handoff, &mut list, &req) {
                Ok(v) => json!({"ok": v}),
                Err((error, code)) => json!({"error": error, "code": code}),
            },
            Err(e) => json!({"error": e.to_string(), "code": "request"}),
        };
        writeln!(out, "{reply}").expect("stdout");
        out.flush().expect("stdout");
    }
}

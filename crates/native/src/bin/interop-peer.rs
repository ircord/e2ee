//! A native device driven by JSON lines on stdin, one reply line per request
//! on stdout. `crates/wasm/interop/interop.mjs` runs it against the wasm
//! build to show that the two builds talk to each other. Bytes are hex.
//!
//! Requests: `{"op": "create", "account": ...}`, `key_packages {n}`,
//! `start_dm {peer, kps}`, `join {welcome}`, `encrypt {group, text}`,
//! `receive {tag, account}`, `self_update {group}`, `confirm {group}`,
//! `process_commit {commit}`, `security_code {peer}`, `identity_key`.
//! Replies are `{"ok": ...}` or `{"error": ..., "code": ...}`.

use std::io::{BufRead as _, Write as _};

use ircord_e2ee_native::{Body, Device, Error, GroupIdBytes, MemoryStorage, Payload, Received};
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
        _ => "error",
    }
}

fn handle(
    device: &mut Option<Device<MemoryStorage>>,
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
        "key_packages" => {
            let n = req.get("n").and_then(Value::as_u64).unwrap_or(1) as usize;
            let kps = d.key_packages(n).map_err(core)?;
            json!(kps.iter().map(|k| hex(k)).collect::<Vec<_>>())
        }
        "start_dm" => {
            let kps = req
                .get("kps")
                .and_then(Value::as_array)
                .ok_or(bad("missing kps".into()))?
                .iter()
                .map(|k| unhex(k.as_str().unwrap_or("")).map_err(bad))
                .collect::<Result<Vec<_>, _>>()?;
            let s = d
                .start_dm(field(req, "peer").map_err(bad)?, &kps)
                .map_err(core)?;
            json!({"group": hex(&s.group_id.0), "welcome": hex(&s.welcome)})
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
    let stdin = std::io::stdin();
    let mut out = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<Value>(&line) {
            Ok(req) => match handle(&mut device, &req) {
                Ok(v) => json!({"ok": v}),
                Err((error, code)) => json!({"error": error, "code": code}),
            },
            Err(e) => json!({"error": e.to_string(), "code": "request"}),
        };
        writeln!(out, "{reply}").expect("stdout");
        out.flush().expect("stdout");
    }
}

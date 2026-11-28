//! The plaintext inside each MLS application message: small versioned JSON.
//!
//! References between messages (replies, edits, reactions, deletes) use the
//! payload's own random `id`, never the server's `msgid`, so a server cannot
//! re-point them. A message too long for one line is split into parts that
//! share an `id`; each part is its own MLS message. See `docs/wire.md`.

use serde::{Deserialize, Serialize};

use crate::codec::{hex, random, unhex};
use crate::envelope::Class;
use crate::error::{Error, Result, malformed};

/// Version written in every payload's `v`.
pub const PAYLOAD_VERSION: u32 = 1;

/// The most parts one message may be split into.
pub const MAX_PARTS: u16 = 16;

/// The longest serialized payload `from_bytes` accepts.
pub const MAX_PAYLOAD_LEN: usize = 4096;

/// A payload's random 128-bit id.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MessageId(pub [u8; 16]);

impl MessageId {
    pub fn random() -> Result<Self> {
        Ok(Self(random()?))
    }

    pub fn to_hex(&self) -> String {
        hex(&self.0)
    }

    pub fn from_hex(s: &str) -> Result<Self> {
        Ok(Self(unhex("message id", s)?))
    }
}

impl core::fmt::Debug for MessageId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "MessageId({})", self.to_hex())
    }
}

impl Serialize for MessageId {
    fn serialize<S: serde::Serializer>(&self, s: S) -> core::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for MessageId {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> core::result::Result<Self, D::Error> {
        let s = <std::borrow::Cow<'de, str>>::deserialize(d)?;
        MessageId::from_hex(&s).map_err(serde::de::Error::custom)
    }
}

/// Whether a text message is an ordinary message or an action (`/me`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    #[default]
    Message,
    Action,
}

impl Kind {
    fn is_message(&self) -> bool {
        *self == Kind::Message
    }
}

/// An encrypted file. The client encrypts the file with `key` before upload;
/// the server sees only an opaque blob.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attachment {
    pub url: String,
    /// The file key, base64url.
    pub key: String,
    /// SHA-256 of the encrypted file, lowercase hex.
    pub sha256: String,
    pub name: String,
    pub mime: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
}

/// A GIF picked from the GIF search, carried inside the ciphertext.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gif {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
}

/// A control event that changes the conversation's encryption state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ControlOp {
    EncryptionOn,
    EncryptionOff,
    /// The sender left the group; an admin removes its devices.
    Left,
}

/// What a payload says.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "lowercase")]
pub enum Body {
    #[serde(rename = "msg")]
    Message {
        text: String,
        #[serde(default, skip_serializing_if = "Kind::is_message")]
        kind: Kind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reply: Option<MessageId>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        attachments: Vec<Attachment>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        gif: Option<Gif>,
    },
    #[serde(rename = "react")]
    Reaction {
        target: MessageId,
        emoji: String,
        #[serde(default, skip_serializing_if = "core::ops::Not::not")]
        remove: bool,
    },
    Edit {
        target: MessageId,
        text: String,
    },
    Delete {
        target: MessageId,
    },
    Control {
        op: ControlOp,
    },
}

impl Body {
    /// The envelope class this body travels in.
    pub fn class(&self) -> Class {
        match self {
            Body::Message { .. } => Class::Message,
            _ => Class::Auxiliary,
        }
    }

    fn text_mut(&mut self) -> Option<&mut String> {
        match self {
            Body::Message { text, .. } | Body::Edit { text, .. } => Some(text),
            _ => None,
        }
    }
}

/// One part of a split message: part `i` of `n`, counting from zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Part {
    pub i: u16,
    pub n: u16,
}

/// The plaintext of one MLS application message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Payload {
    pub v: u32,
    pub id: MessageId,
    #[serde(flatten)]
    pub body: Body,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub part: Option<Part>,
}

impl Payload {
    /// A new payload with a fresh random id.
    pub fn new(body: Body) -> Result<Self> {
        Ok(Self {
            v: PAYLOAD_VERSION,
            id: MessageId::random()?,
            body,
            part: None,
        })
    }

    /// A plain text message.
    pub fn text(text: impl Into<String>) -> Result<Self> {
        Self::new(Body::Message {
            text: text.into(),
            kind: Kind::Message,
            reply: None,
            attachments: Vec::new(),
            gif: None,
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("payloads always serialize")
    }

    /// Parses and checks a received payload.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_PAYLOAD_LEN {
            return Err(Error::TooLarge {
                what: "payload",
                len: bytes.len(),
                max: MAX_PAYLOAD_LEN,
            });
        }
        Self::from_json(bytes)
    }

    /// Parses and checks a payload the host built, before it is split for
    /// sending. Unlike `from_bytes` it accepts payloads of any length.
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let payload: Payload =
            serde_json::from_slice(bytes).map_err(|e| malformed("payload", e.to_string()))?;
        payload.check()?;
        Ok(payload)
    }

    fn check(&self) -> Result<()> {
        if self.v != PAYLOAD_VERSION {
            return Err(malformed("payload", "unknown version"));
        }
        if let Some(Part { i, n }) = self.part {
            if !(2..=MAX_PARTS).contains(&n) || i >= n {
                return Err(malformed("payload", "bad part numbers"));
            }
            if !matches!(self.body, Body::Message { .. } | Body::Edit { .. }) {
                return Err(malformed("payload", "only messages and edits can be split"));
            }
            if i > 0
                && let Body::Message {
                    reply,
                    attachments,
                    gif,
                    ..
                } = &self.body
                && (reply.is_some() || !attachments.is_empty() || gif.is_some())
            {
                return Err(malformed("payload", "only part 0 carries metadata"));
            }
        }
        Ok(())
    }

    /// Splits this payload so that every part serializes to at most
    /// `max_len` bytes. A payload that fits is returned unchanged.
    pub fn split(&self, max_len: usize) -> Result<Vec<Payload>> {
        if self.to_bytes().len() <= max_len {
            return Ok(vec![self.clone()]);
        }
        let mut template = self.clone();
        let Some(text) = template.body.text_mut() else {
            return Err(Error::TooLarge {
                what: "payload",
                len: self.to_bytes().len(),
                max: max_len,
            });
        };
        let full_text = core::mem::take(text);
        if full_text.is_empty() {
            // Nothing to split: the metadata alone is too large.
            return Err(Error::TooLarge {
                what: "payload metadata",
                len: self.to_bytes().len(),
                max: max_len,
            });
        }
        let mut rest: &str = &full_text;
        // Measured with n at its largest, so that fixing n later never makes
        // a part longer.
        let probe = |p: &mut Payload, chunk: &str, i: u16| {
            *p.body.text_mut().expect("text body") = chunk.to_owned();
            p.part = Some(Part { i, n: MAX_PARTS });
            if i > 0
                && let Body::Message {
                    reply,
                    attachments,
                    gif,
                    ..
                } = &mut p.body
            {
                *reply = None;
                attachments.clear();
                *gif = None;
            }
            p.to_bytes().len()
        };
        let mut parts = Vec::new();
        while !rest.is_empty() {
            let i = parts.len() as u16;
            if i >= MAX_PARTS {
                return Err(Error::TooLarge {
                    what: "message",
                    len: self.to_bytes().len(),
                    max: max_len * MAX_PARTS as usize,
                });
            }
            let mut part = template.clone();
            // The longest prefix, cut at a character boundary, whose part
            // fits. JSON escaping makes the size grow unevenly with the text,
            // so search instead of estimating.
            let floor = |mut at: usize| {
                while !rest.is_char_boundary(at) {
                    at -= 1;
                }
                at
            };
            let (mut lo, mut hi) = (0usize, floor(rest.len().min(max_len)));
            while lo < hi {
                let mid = floor(lo + (hi - lo).div_ceil(2));
                if mid <= lo {
                    // No boundary strictly between lo and hi other than hi.
                    if probe(&mut part, &rest[..hi], i) <= max_len {
                        lo = hi;
                    }
                    break;
                }
                if probe(&mut part, &rest[..mid], i) <= max_len {
                    lo = mid;
                } else {
                    hi = floor(mid - 1);
                }
            }
            let take = lo;
            if take == 0 {
                return Err(Error::TooLarge {
                    what: "payload metadata",
                    len: probe(&mut part, "", i),
                    max: max_len,
                });
            }
            probe(&mut part, &rest[..take], i);
            parts.push(part);
            rest = &rest[take..];
        }
        let n = parts.len() as u16;
        for (i, p) in parts.iter_mut().enumerate() {
            p.part = Some(Part { i: i as u16, n });
        }
        Ok(parts)
    }
}

/// Where a part came from: the group, the sending account and device, and
/// the message. Device ids are unique only within an account, so the account
/// is part of the key.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub(crate) struct PartKey {
    pub(crate) group: Vec<u8>,
    pub(crate) account: String,
    pub(crate) device: [u8; 16],
    pub(crate) id: MessageId,
}

/// Parts received so far, kept until the message is complete.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct PartBuffer {
    pending: Vec<(PartKey, Pending)>,
    /// Insertion counter, to evict the oldest message first.
    clock: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Pending {
    n: u16,
    seen: u64,
    /// Part 0's payload with its text and part numbers cleared and the
    /// part-0-only fields removed, as JSON: every part must match it.
    shape: Vec<u8>,
    /// Each part as its serialized JSON.
    parts: Vec<Option<Vec<u8>>>,
}

/// The most incomplete messages kept at once.
const MAX_PENDING: usize = 64;

/// The result of offering a part to the buffer.
pub(crate) enum Assembly {
    Complete(Payload),
    Waiting { have: u16, of: u16 },
}

/// What every part of one message has in common.
fn shape(payload: &Payload) -> Vec<u8> {
    let mut p = payload.clone();
    p.part = None;
    match &mut p.body {
        Body::Message {
            text,
            reply,
            attachments,
            gif,
            ..
        } => {
            text.clear();
            *reply = None;
            attachments.clear();
            *gif = None;
        }
        Body::Edit { text, .. } => text.clear(),
        _ => {}
    }
    p.to_bytes()
}

impl PartBuffer {
    pub(crate) fn offer(&mut self, key: PartKey, payload: Payload) -> Result<Assembly> {
        let Some(Part { i, n }) = payload.part else {
            return Ok(Assembly::Complete(payload));
        };
        let shape = shape(&payload);
        self.clock += 1;
        let pos = match self.pending.iter().position(|(k, _)| *k == key) {
            Some(pos) => pos,
            None => {
                if self.pending.len() >= MAX_PENDING {
                    let oldest = (0..self.pending.len())
                        .min_by_key(|&j| self.pending[j].1.seen)
                        .expect("not empty");
                    self.pending.remove(oldest);
                }
                self.pending.push((
                    key,
                    Pending {
                        n,
                        seen: 0,
                        shape: shape.clone(),
                        parts: vec![None; n as usize],
                    },
                ));
                self.pending.len() - 1
            }
        };
        let entry = &mut self.pending[pos].1;
        entry.seen = self.clock;
        if entry.n != n {
            return Err(malformed("payload", "part count differs between parts"));
        }
        if entry.shape != shape {
            return Err(malformed("payload", "parts of one message differ"));
        }
        let slot = &mut entry.parts[i as usize];
        if slot.is_some() {
            return Err(malformed("payload", "duplicate part"));
        }
        *slot = Some(payload.to_bytes());
        let have = entry.parts.iter().filter(|p| p.is_some()).count() as u16;
        if have < n {
            return Ok(Assembly::Waiting { have, of: n });
        }
        let (_, entry) = self.pending.remove(pos);
        let mut parts = entry
            .parts
            .into_iter()
            .map(|p| Payload::from_bytes(&p.expect("all parts present")));
        let mut whole = parts.next().expect("n >= 2")?;
        let text = whole.body.text_mut().expect("split payloads carry text");
        for p in parts {
            let mut p = p?;
            text.push_str(p.body.text_mut().expect("same type as part 0"));
        }
        whole.part = None;
        Ok(Assembly::Complete(whole))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> PartKey {
        PartKey {
            group: vec![1],
            account: "alice".into(),
            device: [2; 16],
            id: MessageId([3; 16]),
        }
    }

    #[test]
    fn json_shape() {
        let mut p = Payload::text("hi").unwrap();
        p.id = MessageId([0xab; 16]);
        assert_eq!(
            String::from_utf8(p.to_bytes()).unwrap(),
            r#"{"v":1,"id":"abababababababababababababababab","t":"msg","text":"hi"}"#
        );
        assert_eq!(Payload::from_bytes(&p.to_bytes()).unwrap(), p);
    }

    #[test]
    fn rejects_bad_payloads() {
        for bad in [
            r#"{"v":2,"id":"abababababababababababababababab","t":"msg","text":"hi"}"#,
            r#"{"v":1,"id":"ab","t":"msg","text":"hi"}"#,
            r#"{"v":1,"id":"abababababababababababababababab","t":"nope"}"#,
            r#"{"v":1,"id":"abababababababababababababababab","t":"msg"}"#,
            r#"{"v":1,"id":"abababababababababababababababab","t":"msg","text":"hi","part":{"i":2,"n":2}}"#,
            r#"{"v":1,"id":"abababababababababababababababab","t":"msg","text":"hi","part":{"i":0,"n":1}}"#,
            r#"{"v":1,"id":"abababababababababababababababab","t":"delete","target":"abababababababababababababababab","part":{"i":0,"n":2}}"#,
            r#"[]"#,
        ] {
            assert!(Payload::from_bytes(bad.as_bytes()).is_err(), "{bad}");
        }
    }

    #[test]
    fn split_and_reassemble() {
        let text: String = "héllo wörld, ".repeat(400);
        let mut p = Payload::text(text.clone()).unwrap();
        if let Body::Message { reply, .. } = &mut p.body {
            *reply = Some(MessageId([9; 16]));
        }
        let parts = p.split(1000).unwrap();
        assert!(parts.len() > 1);
        let mut buf = PartBuffer::default();
        let mut done = None;
        for part in parts.iter().rev() {
            assert!(part.to_bytes().len() <= 1000);
            let back = Payload::from_bytes(&part.to_bytes()).unwrap();
            if let Assembly::Complete(p) = buf.offer(key(), back).unwrap() {
                done = Some(p);
            }
        }
        assert_eq!(done.unwrap(), p);
    }

    #[test]
    fn short_payload_is_not_split() {
        let p = Payload::text("short").unwrap();
        assert_eq!(p.split(1000).unwrap(), vec![p]);
    }

    #[test]
    fn too_long_or_unsplittable() {
        let p = Payload::text("x".repeat(100 * 17)).unwrap();
        assert!(p.split(100).is_err());
        let d = Payload::new(Body::Delete {
            target: MessageId([1; 16]),
        })
        .unwrap();
        assert!(d.split(10).is_err());
    }

    #[test]
    fn parts_are_kept_apart_by_account_and_must_agree() {
        let p = Payload::text("y".repeat(3000)).unwrap();
        let parts = p.split(1000).unwrap();
        let mut buf = PartBuffer::default();
        buf.offer(key(), parts[0].clone()).unwrap();
        // Another account's device with the same device id cannot fill in.
        let mut other = key();
        other.account = "mallory".into();
        for part in &parts[1..] {
            assert!(matches!(
                buf.offer(other.clone(), part.clone()).unwrap(),
                Assembly::Waiting { .. }
            ));
        }
        // A part whose other fields differ from part 0 is refused.
        let mut action = parts[1].clone();
        if let Body::Message { kind, .. } = &mut action.body {
            *kind = Kind::Action;
        }
        assert!(buf.offer(key(), action).is_err());
    }

    #[test]
    fn duplicate_part_is_rejected() {
        let p = Payload::text("y".repeat(3000)).unwrap();
        let parts = p.split(1000).unwrap();
        let mut buf = PartBuffer::default();
        buf.offer(key(), parts[0].clone()).unwrap();
        assert!(buf.offer(key(), parts[0].clone()).is_err());
    }
}

//! The value of the `+ircord/e2ee` message tag.
//!
//! ```text
//! 1.m.<base64url MLS message>   a message people read
//! 1.a.<base64url MLS message>   an auxiliary event: reaction, edit, delete, control
//! ```
//!
//! The class is in the clear so the backend can skip unread counts and pushes
//! for auxiliary events. It is also bound into the MLS message as its
//! authenticated data, so a server that flips it is detected on decryption.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::error::{Error, Result, malformed};

/// The tag that carries the envelope.
pub const TAG_NAME: &str = "+ircord/e2ee";

/// Format version written in the first field.
pub const ENVELOPE_VERSION: &str = "1";

/// Characters of tag value the client may use per line by default. The
/// backend accepts 4,094 bytes of tags per line; the rest is left for the
/// tag name and `+ircord/client-id`.
pub const DEFAULT_TAG_BUDGET: usize = 3840;

/// The longest tag value `parse` accepts. Nothing longer fits an IRC line.
pub const MAX_TAG_VALUE_LEN: usize = 4096;

/// The fixed body of the `PRIVMSG` that carries an envelope.
pub const PLACEHOLDER_BODY: &str = "[encrypted message - open IRCord to read]";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Class {
    /// `m`: a message, counted as unread and pushed.
    Message,
    /// `a`: an auxiliary event, not counted and not pushed.
    Auxiliary,
}

impl Class {
    fn letter(self) -> char {
        match self {
            Class::Message => 'm',
            Class::Auxiliary => 'a',
        }
    }

    /// The MLS authenticated data for this class: the envelope prefix
    /// without its trailing dot, for example `1.m`.
    pub fn aad(self) -> Vec<u8> {
        format!("{ENVELOPE_VERSION}.{}", self.letter()).into_bytes()
    }
}

/// A parsed tag value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub class: Class,
    /// A serialized `MLSMessage` carrying a `PrivateMessage`.
    pub mls_message: Vec<u8>,
}

impl Envelope {
    /// Characters the tag value will have for an MLS message of `len` bytes.
    pub fn encoded_len(len: usize) -> usize {
        // "1.m." plus unpadded base64.
        4 + (len * 4).div_ceil(3)
    }

    pub fn encode(&self) -> String {
        let mut out = String::with_capacity(Self::encoded_len(self.mls_message.len()));
        out.push_str(ENVELOPE_VERSION);
        out.push('.');
        out.push(self.class.letter());
        out.push('.');
        URL_SAFE_NO_PAD.encode_string(&self.mls_message, &mut out);
        out
    }

    /// Parses a tag value as received, after IRC tag unescaping. Only the
    /// exact canonical form is accepted.
    pub fn parse(value: &str) -> Result<Self> {
        if value.len() > MAX_TAG_VALUE_LEN {
            return Err(Error::TooLarge {
                what: "envelope",
                len: value.len(),
                max: MAX_TAG_VALUE_LEN,
            });
        }
        let mut fields = value.splitn(3, '.');
        let (Some(version), Some(class), Some(payload)) =
            (fields.next(), fields.next(), fields.next())
        else {
            return Err(malformed("envelope", "expected three dot-separated fields"));
        };
        if version != ENVELOPE_VERSION {
            return Err(malformed("envelope", "unknown version"));
        }
        let class = match class {
            "m" => Class::Message,
            "a" => Class::Auxiliary,
            _ => return Err(malformed("envelope", "unknown class")),
        };
        if payload.is_empty() {
            return Err(malformed("envelope", "empty payload"));
        }
        let mls_message = URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|e| malformed("envelope", format!("payload is not base64url: {e}")))?;
        Ok(Self { class, mls_message })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        for class in [Class::Message, Class::Auxiliary] {
            for len in [1usize, 2, 3, 4, 100, 2879] {
                let env = Envelope {
                    class,
                    mls_message: (0..len).map(|i| i as u8).collect(),
                };
                let s = env.encode();
                assert_eq!(s.len(), Envelope::encoded_len(len));
                assert_eq!(Envelope::parse(&s).unwrap(), env);
            }
        }
    }

    #[test]
    fn rejects_non_canonical_forms() {
        for bad in [
            "",
            "1",
            "1.m",
            "1.m.",
            "2.m.AA",
            "1.x.AA",
            "1.M.AA",
            "1.m.AA==",
            "1.m.A",
            "1.m.AB",
            "1.m.A+",
            "1.m.A/",
            "1.m.AA.AA",
            " 1.m.AA",
        ] {
            assert!(Envelope::parse(bad).is_err(), "{bad:?}");
        }
        assert!(Envelope::parse("1.m.AA").is_ok());
        let long = format!("1.m.{}", "A".repeat(MAX_TAG_VALUE_LEN));
        assert!(matches!(
            Envelope::parse(&long),
            Err(Error::TooLarge { .. })
        ));
    }
}

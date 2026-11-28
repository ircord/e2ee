//! Handshake objects and the `TAGMSG` lines that carry them between
//! backends (`docs/wire.md`, section 11).
//!
//! The backends build and read these; the core holds the reference
//! encoding, which the shared test vectors pin, so that every
//! implementation agrees on every byte.
//!
//! ```text
//! h.<kind>.<transfer>.<index>.<count>.<data>
//! ```

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::codec::{Reader, Writer};
use crate::device::GROUP_ID_LEN;
use crate::error::{Error, Result, malformed};
use crate::identity::account_from;

/// The longest handshake tag value: what the phase 1 self-test proves a
/// connection carries.
pub const MAX_HANDSHAKE_LINE: usize = 3804;

/// Bytes of object per line. Its base64url and the longest header fit
/// [`MAX_HANDSHAKE_LINE`].
pub const CHUNK_LEN: usize = 2816;

/// The most lines one object may take.
pub const MAX_CHUNKS: usize = 32;

/// The largest object.
pub const MAX_OBJECT_LEN: usize = CHUNK_LEN * MAX_CHUNKS;

/// Bytes of a transfer id.
pub const TRANSFER_LEN: usize = 16;

/// The kinds of handshake object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ObjectKind {
    /// `q`: directory request.
    DirectoryRequest,
    /// `d`: directory reply.
    DirectoryReply,
    /// `c`: commit.
    Commit,
    /// `w`: Welcome.
    Welcome,
    /// `k`: receipt for a Welcome.
    WelcomeReceipt,
    /// `l`: log request.
    LogRequest,
    /// `j`: rejoin request.
    RejoinRequest,
    /// `n`: notice.
    Notice,
}

impl ObjectKind {
    pub fn letter(self) -> char {
        match self {
            Self::DirectoryRequest => 'q',
            Self::DirectoryReply => 'd',
            Self::Commit => 'c',
            Self::Welcome => 'w',
            Self::WelcomeReceipt => 'k',
            Self::LogRequest => 'l',
            Self::RejoinRequest => 'j',
            Self::Notice => 'n',
        }
    }

    pub fn from_letter(s: &str) -> Result<Self> {
        Ok(match s {
            "q" => Self::DirectoryRequest,
            "d" => Self::DirectoryReply,
            "c" => Self::Commit,
            "w" => Self::Welcome,
            "k" => Self::WelcomeReceipt,
            "l" => Self::LogRequest,
            "j" => Self::RejoinRequest,
            "n" => Self::Notice,
            _ => return Err(malformed("handshake line", "unknown kind")),
        })
    }
}

/// One handshake line's tag value, parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    pub kind: ObjectKind,
    pub transfer: [u8; TRANSFER_LEN],
    pub index: u8,
    pub count: u8,
    pub data: Vec<u8>,
}

fn decimal(s: &str) -> Result<u8> {
    let bad = || malformed("handshake line", "index and count are decimal");
    if s.is_empty() || s.len() > 2 || (s.len() > 1 && s.starts_with('0')) {
        return Err(bad());
    }
    if !s.bytes().all(|c| c.is_ascii_digit()) {
        return Err(bad());
    }
    s.parse().map_err(|_| bad())
}

impl Line {
    pub fn encode(&self) -> String {
        let mut out = format!(
            "h.{}.{}.{}.{}.",
            self.kind.letter(),
            URL_SAFE_NO_PAD.encode(self.transfer),
            self.index,
            self.count
        );
        URL_SAFE_NO_PAD.encode_string(&self.data, &mut out);
        out
    }

    /// Parses a tag value as received, after IRC tag unescaping. Only the
    /// canonical form is accepted.
    pub fn parse(value: &str) -> Result<Self> {
        const WHAT: &str = "handshake line";
        if value.len() > MAX_HANDSHAKE_LINE {
            return Err(Error::TooLarge {
                what: WHAT,
                len: value.len(),
                max: MAX_HANDSHAKE_LINE,
            });
        }
        let f: Vec<&str> = value.split('.').collect();
        let [marker, kind, transfer, index, count, data] = f.as_slice() else {
            return Err(malformed(WHAT, "expected six dot-separated fields"));
        };
        if *marker != "h" {
            return Err(malformed(WHAT, "not a handshake line"));
        }
        let kind = ObjectKind::from_letter(kind)?;
        let transfer: [u8; TRANSFER_LEN] = URL_SAFE_NO_PAD
            .decode(transfer)
            .ok()
            .and_then(|t| t.try_into().ok())
            .ok_or_else(|| malformed(WHAT, "transfer is not 16 bytes of base64url"))?;
        let index = decimal(index)?;
        let count = decimal(count)?;
        if count == 0 || count as usize > MAX_CHUNKS || index >= count {
            return Err(malformed(WHAT, "bad index or count"));
        }
        if data.is_empty() {
            return Err(malformed(WHAT, "empty data"));
        }
        let data = URL_SAFE_NO_PAD
            .decode(data)
            .map_err(|e| malformed(WHAT, format!("data is not base64url: {e}")))?;
        if data.len() > CHUNK_LEN {
            return Err(malformed(WHAT, "chunk too large"));
        }
        Ok(Self {
            kind,
            transfer,
            index,
            count,
            data,
        })
    }
}

/// Cuts an object into the tag values of its lines, in order.
pub fn split(kind: ObjectKind, transfer: [u8; TRANSFER_LEN], object: &[u8]) -> Result<Vec<String>> {
    if object.is_empty() || object.len() > MAX_OBJECT_LEN {
        return Err(Error::TooLarge {
            what: "handshake object",
            len: object.len(),
            max: MAX_OBJECT_LEN,
        });
    }
    let chunks: Vec<&[u8]> = object.chunks(CHUNK_LEN).collect();
    let count = chunks.len() as u8;
    Ok(chunks
        .into_iter()
        .enumerate()
        .map(|(i, data)| {
            Line {
                kind,
                transfer,
                index: i as u8,
                count,
                data: data.to_vec(),
            }
            .encode()
        })
        .collect())
}

/// Joins the lines of one transfer, in any order, into its object. Fails on
/// a missing chunk, two kinds or transfers, a count that differs, or two
/// different chunks for one index.
pub fn join(lines: &[Line]) -> Result<(ObjectKind, Vec<u8>)> {
    const WHAT: &str = "handshake transfer";
    let first = lines.first().ok_or_else(|| malformed(WHAT, "no lines"))?;
    let mut slots: Vec<Option<&[u8]>> = vec![None; first.count as usize];
    for line in lines {
        if line.kind != first.kind || line.transfer != first.transfer {
            return Err(malformed(WHAT, "lines of two transfers"));
        }
        if line.count != first.count {
            return Err(malformed(WHAT, "chunk counts differ"));
        }
        let slot = slots
            .get_mut(line.index as usize)
            .ok_or_else(|| malformed(WHAT, "index beyond count"))?;
        match slot {
            Some(d) if *d != line.data.as_slice() => {
                return Err(malformed(WHAT, "two chunks for one index"));
            }
            _ => *slot = Some(&line.data),
        }
    }
    let mut out = Vec::new();
    for s in slots {
        out.extend_from_slice(s.ok_or_else(|| malformed(WHAT, "a chunk is missing"))?);
    }
    Ok((first.kind, out))
}

/// Where a resent commit or Welcome was first seen: the IRC server's time
/// and message id of its last line, and the account that sent it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origin {
    /// Milliseconds since 1970.
    pub time: u64,
    pub msgid: Vec<u8>,
    pub account: String,
}

fn write_origin(w: &mut Writer, origin: &Option<Origin>) -> Result<()> {
    match origin {
        None => {
            w.u8(0);
        }
        Some(o) => {
            if o.msgid.len() > u8::MAX as usize {
                return Err(malformed("origin", "msgid too long"));
            }
            w.u8(1)
                .u64(o.time)
                .opaque8(&o.msgid)
                .opaque8(o.account.as_bytes());
        }
    }
    Ok(())
}

fn read_origin(r: &mut Reader, what: &'static str) -> Result<Option<Origin>> {
    match r.u8()? {
        0 => Ok(None),
        1 => Ok(Some(Origin {
            time: r.u64()?,
            msgid: r.opaque8()?.to_vec(),
            account: account_from(r.opaque8()?, what)?,
        })),
        _ => Err(malformed(what, "origin flag is not 0 or 1")),
    }
}

const VERSION: u8 = 1;

fn start<'a>(what: &'static str, bytes: &'a [u8]) -> Result<Reader<'a>> {
    let mut r = Reader::new(what, bytes);
    if r.u8()? != VERSION {
        return Err(malformed(what, "unknown version"));
    }
    Ok(r)
}

fn mls_blob<'a>(r: &mut Reader<'a>, what: &'static str) -> Result<&'a [u8]> {
    let b = r.opaque24()?;
    if b.is_empty() {
        return Err(malformed(what, "empty MLS message"));
    }
    Ok(b)
}

fn check_blob(what: &'static str, b: &[u8], max: usize) -> Result<()> {
    if b.is_empty() || b.len() > max {
        return Err(malformed(what, "empty or too large"));
    }
    Ok(())
}

/// `q`: "send me this account's devices and one key package each".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryRequest {
    pub account: String,
}

impl DirectoryRequest {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(VERSION).opaque8(self.account.as_bytes());
        w.finish()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        const WHAT: &str = "directory request";
        let mut r = start(WHAT, bytes)?;
        let account = account_from(r.opaque8()?, WHAT)?;
        r.finish()?;
        Ok(Self { account })
    }
}

/// One device in a directory reply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryEntry {
    pub certificate: Vec<u8>,
    pub key_package: Vec<u8>,
}

/// What a directory reply found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Directory {
    /// The account has encryption on the answering server.
    Found {
        identity_key: [u8; 32],
        device_list: Vec<u8>,
        entries: Vec<DirectoryEntry>,
    },
    /// The answering server has no encryption for this account.
    NotSetUp,
}

/// `d`: the devices one server holds for an account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryReply {
    pub account: String,
    /// The answering IRCord server's host name.
    pub server: String,
    pub directory: Directory,
}

const MAX_SERVER_LEN: usize = 253;

impl DirectoryReply {
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        const WHAT: &str = "directory reply";
        if self.server.is_empty() || self.server.len() > MAX_SERVER_LEN {
            return Err(malformed(WHAT, "server name must be 1 to 253 bytes"));
        }
        let mut w = Writer::new();
        w.u8(VERSION)
            .opaque8(self.account.as_bytes())
            .opaque8(self.server.as_bytes());
        match &self.directory {
            Directory::NotSetUp => {
                w.u8(1);
            }
            Directory::Found {
                identity_key,
                device_list,
                entries,
            } => {
                if entries.is_empty() || entries.len() > crate::group::MAX_LISTED_DEVICES {
                    return Err(malformed(WHAT, "1 to 64 entries"));
                }
                check_blob(WHAT, device_list, u16::MAX as usize)?;
                w.u8(0)
                    .fixed(identity_key)
                    .opaque16(device_list)
                    .u8(entries.len() as u8);
                for e in entries {
                    check_blob(WHAT, &e.certificate, u16::MAX as usize)?;
                    check_blob(WHAT, &e.key_package, u16::MAX as usize)?;
                    w.opaque16(&e.certificate).opaque16(&e.key_package);
                }
            }
        }
        Ok(w.finish())
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        const WHAT: &str = "directory reply";
        let mut r = start(WHAT, bytes)?;
        let account = account_from(r.opaque8()?, WHAT)?;
        let server = core::str::from_utf8(r.opaque8()?)
            .map_err(|_| malformed(WHAT, "server name is not UTF-8"))?
            .to_owned();
        if server.is_empty() || server.len() > MAX_SERVER_LEN {
            return Err(malformed(WHAT, "server name must be 1 to 253 bytes"));
        }
        let directory = match r.u8()? {
            1 => Directory::NotSetUp,
            0 => {
                let identity_key = r.fixed()?;
                let device_list = r.opaque16()?.to_vec();
                check_blob(WHAT, &device_list, u16::MAX as usize)?;
                let count = r.u8()? as usize;
                if count == 0 || count > crate::group::MAX_LISTED_DEVICES {
                    return Err(malformed(WHAT, "1 to 64 entries"));
                }
                let mut entries = Vec::with_capacity(count);
                for _ in 0..count {
                    let certificate = r.opaque16()?.to_vec();
                    let key_package = r.opaque16()?.to_vec();
                    check_blob(WHAT, &certificate, u16::MAX as usize)?;
                    check_blob(WHAT, &key_package, u16::MAX as usize)?;
                    entries.push(DirectoryEntry {
                        certificate,
                        key_package,
                    });
                }
                Directory::Found {
                    identity_key,
                    device_list,
                    entries,
                }
            }
            _ => return Err(malformed(WHAT, "unknown status")),
        };
        r.finish()?;
        Ok(Self {
            account,
            server,
            directory,
        })
    }
}

/// `c`: a commit for one epoch of a conversation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitObject {
    pub group_id: [u8; GROUP_ID_LEN],
    /// The epoch the commit applies to.
    pub epoch: u64,
    pub origin: Option<Origin>,
    pub commit: Vec<u8>,
}

impl CommitObject {
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        check_blob("commit object", &self.commit, MAX_OBJECT_LEN)?;
        let mut w = Writer::new();
        w.u8(VERSION).fixed(&self.group_id).u64(self.epoch);
        write_origin(&mut w, &self.origin)?;
        w.opaque24(&self.commit);
        Ok(w.finish())
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        const WHAT: &str = "commit object";
        let mut r = start(WHAT, bytes)?;
        let group_id = r.fixed()?;
        let epoch = r.u64()?;
        let origin = read_origin(&mut r, WHAT)?;
        let commit = mls_blob(&mut r, WHAT)?.to_vec();
        check_blob(WHAT, &commit, MAX_OBJECT_LEN)?;
        r.finish()?;
        Ok(Self {
            group_id,
            epoch,
            origin,
            commit,
        })
    }
}

/// Whether a Welcome opens a DM or a group. A hint for the backend: the
/// device decides from the group context.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConversationKind {
    Dm,
    Group,
}

/// `w`: a Welcome for the accounts it is sent to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WelcomeObject {
    pub group_id: [u8; GROUP_ID_LEN],
    /// The epoch the Welcome opens.
    pub epoch: u64,
    pub kind: ConversationKind,
    /// The DM this one replaces, after one side started fresh.
    pub replaces: Option<[u8; GROUP_ID_LEN]>,
    pub origin: Option<Origin>,
    pub welcome: Vec<u8>,
}

impl WelcomeObject {
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        const WHAT: &str = "welcome object";
        check_blob(WHAT, &self.welcome, MAX_OBJECT_LEN)?;
        if self.replaces.is_some() && self.kind == ConversationKind::Group {
            return Err(malformed(WHAT, "only a DM replaces another"));
        }
        let mut w = Writer::new();
        w.u8(VERSION)
            .fixed(&self.group_id)
            .u64(self.epoch)
            .u8(match self.kind {
                ConversationKind::Dm => 0,
                ConversationKind::Group => 1,
            })
            .opaque8(self.replaces.as_ref().map(|g| g.as_slice()).unwrap_or(&[]));
        write_origin(&mut w, &self.origin)?;
        w.opaque24(&self.welcome);
        Ok(w.finish())
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        const WHAT: &str = "welcome object";
        let mut r = start(WHAT, bytes)?;
        let group_id = r.fixed()?;
        let epoch = r.u64()?;
        let kind = match r.u8()? {
            0 => ConversationKind::Dm,
            1 => ConversationKind::Group,
            _ => return Err(malformed(WHAT, "unknown kind")),
        };
        let replaces = match r.opaque8()? {
            [] => None,
            g if g.len() == GROUP_ID_LEN && kind == ConversationKind::Dm => {
                Some(g.try_into().expect("length checked"))
            }
            _ => return Err(malformed(WHAT, "bad replaces")),
        };
        let origin = read_origin(&mut r, WHAT)?;
        let welcome = mls_blob(&mut r, WHAT)?.to_vec();
        check_blob(WHAT, &welcome, MAX_OBJECT_LEN)?;
        r.finish()?;
        Ok(Self {
            group_id,
            epoch,
            kind,
            replaces,
            origin,
            welcome,
        })
    }
}

fn group_epoch(what: &'static str, bytes: &[u8]) -> Result<([u8; GROUP_ID_LEN], u64)> {
    let mut r = start(what, bytes)?;
    let group_id = r.fixed()?;
    let epoch = r.u64()?;
    r.finish()?;
    Ok((group_id, epoch))
}

fn write_group_epoch(group_id: &[u8; GROUP_ID_LEN], epoch: u64) -> Vec<u8> {
    let mut w = Writer::new();
    w.u8(VERSION).fixed(group_id).u64(epoch);
    w.finish()
}

/// `k`: a Welcome arrived; the sender stops retrying.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WelcomeReceipt {
    pub group_id: [u8; GROUP_ID_LEN],
    pub epoch: u64,
}

impl WelcomeReceipt {
    pub fn to_bytes(&self) -> Vec<u8> {
        write_group_epoch(&self.group_id, self.epoch)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let (group_id, epoch) = group_epoch("welcome receipt", bytes)?;
        Ok(Self { group_id, epoch })
    }
}

/// `l`: "send me this group's commits from this epoch, and any Welcome for
/// me".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogRequest {
    pub group_id: [u8; GROUP_ID_LEN],
    pub from_epoch: u64,
}

impl LogRequest {
    pub fn to_bytes(&self) -> Vec<u8> {
        write_group_epoch(&self.group_id, self.from_epoch)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let (group_id, from_epoch) = group_epoch("log request", bytes)?;
        Ok(Self {
            group_id,
            from_epoch,
        })
    }
}

/// What a notice says changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoticeWhat {
    DeviceList,
    Identity,
}

/// `n`: "my devices changed; ask again".
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notice {
    pub what: NoticeWhat,
    /// The new device list's counter.
    pub counter: u64,
}

impl Notice {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(VERSION)
            .u8(match self.what {
                NoticeWhat::DeviceList => 1,
                NoticeWhat::Identity => 2,
            })
            .u64(self.counter);
        w.finish()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        const WHAT: &str = "notice";
        let mut r = start(WHAT, bytes)?;
        let what = match r.u8()? {
            1 => NoticeWhat::DeviceList,
            2 => NoticeWhat::Identity,
            _ => return Err(malformed(WHAT, "unknown what")),
        };
        let counter = r.u64()?;
        r.finish()?;
        Ok(Self { what, counter })
    }
}

/// Any handshake object, parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Object {
    DirectoryRequest(DirectoryRequest),
    DirectoryReply(DirectoryReply),
    Commit(CommitObject),
    Welcome(WelcomeObject),
    WelcomeReceipt(WelcomeReceipt),
    LogRequest(LogRequest),
    RejoinRequest(crate::group::RejoinRequest),
    Notice(Notice),
}

impl Object {
    /// Parses an object of the kind its lines named.
    pub fn parse(kind: ObjectKind, bytes: &[u8]) -> Result<Self> {
        Ok(match kind {
            ObjectKind::DirectoryRequest => {
                Self::DirectoryRequest(DirectoryRequest::from_bytes(bytes)?)
            }
            ObjectKind::DirectoryReply => Self::DirectoryReply(DirectoryReply::from_bytes(bytes)?),
            ObjectKind::Commit => Self::Commit(CommitObject::from_bytes(bytes)?),
            ObjectKind::Welcome => Self::Welcome(WelcomeObject::from_bytes(bytes)?),
            ObjectKind::WelcomeReceipt => Self::WelcomeReceipt(WelcomeReceipt::from_bytes(bytes)?),
            ObjectKind::LogRequest => Self::LogRequest(LogRequest::from_bytes(bytes)?),
            ObjectKind::RejoinRequest => {
                Self::RejoinRequest(crate::group::RejoinRequest::from_bytes(bytes)?)
            }
            ObjectKind::Notice => Self::Notice(Notice::from_bytes(bytes)?),
        })
    }

    /// Encodes the object. Anything `parse` accepted encodes, to the same
    /// bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        Ok(match self {
            Self::DirectoryRequest(o) => o.to_bytes(),
            Self::DirectoryReply(o) => o.to_bytes()?,
            Self::Commit(o) => o.to_bytes()?,
            Self::Welcome(o) => o.to_bytes()?,
            Self::WelcomeReceipt(o) => o.to_bytes(),
            Self::LogRequest(o) => o.to_bytes(),
            Self::RejoinRequest(o) => o.to_bytes(),
            Self::Notice(o) => o.to_bytes(),
        })
    }
}

/// Parses an object of a kind and re-encodes it, to check that it is
/// canonical. Used by the vectors.
pub fn reencode(kind: ObjectKind, bytes: &[u8]) -> Result<Vec<u8>> {
    Object::parse(kind, bytes)?.to_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_object_splits_within_the_line_limit_and_joins() {
        let object: Vec<u8> = (0..MAX_OBJECT_LEN).map(|i| i as u8).collect();
        let lines = split(ObjectKind::Welcome, [0xff; 16], &object).unwrap();
        assert_eq!(lines.len(), MAX_CHUNKS);
        assert!(lines.iter().all(|l| l.len() <= MAX_HANDSHAKE_LINE));
        let mut parsed: Vec<Line> = lines.iter().map(|l| Line::parse(l).unwrap()).collect();
        parsed.reverse();
        assert_eq!(
            join(&parsed).unwrap(),
            (ObjectKind::Welcome, object.clone())
        );
        parsed.pop();
        assert!(join(&parsed).is_err());
        assert!(split(ObjectKind::Welcome, [0; 16], &[0; MAX_OBJECT_LEN + 1]).is_err());
    }

    #[test]
    fn lines_must_be_canonical() {
        let good = split(ObjectKind::Commit, [1; 16], b"abc")
            .unwrap()
            .remove(0);
        assert_eq!(Line::parse(&good).unwrap().encode(), good);
        let t = URL_SAFE_NO_PAD.encode([1u8; 16]);
        for bad in [
            format!("1.c.{t}.0.1.YWJj"),
            format!("h.x.{t}.0.1.YWJj"),
            format!("h.c.{t}.1.1.YWJj"),
            format!("h.c.{t}.00.1.YWJj"),
            format!("h.c.{t}.0.33.YWJj"),
            format!("h.c.{t}.0.0.YWJj"),
            format!("h.c.{t}.0.1."),
            format!("h.c.{t}.0.1.YWJj="),
            format!("h.c.{t}.0.1.YWJj.x"),
            "h.c.AAAA.0.1.YWJj".to_string(),
            format!("h.c.{t}.+0.1.YWJj"),
        ] {
            assert!(Line::parse(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn joining_refuses_conflicts() {
        let a = Line::parse(&split(ObjectKind::Commit, [1; 16], b"abc").unwrap()[0]).unwrap();
        let mut b = a.clone();
        b.data = b"xyz".to_vec();
        assert!(join(&[a.clone(), b]).is_err());
        assert!(join(&[a.clone(), a.clone()]).is_ok());
        let mut c = a.clone();
        c.transfer = [2; 16];
        assert!(join(&[a, c]).is_err());
    }
}

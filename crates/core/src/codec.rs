//! The small binary encoding used for certificates, device lists, group
//! settings and handshake objects.
//!
//! Integers are big-endian. `opaque8`, `opaque16` and `opaque24` are a
//! length of one, two or three bytes followed by that many bytes. Readers
//! reject trailing bytes. See `docs/wire.md`.

use crate::error::{Result, malformed};

pub(crate) struct Writer(Vec<u8>);

impl Writer {
    pub(crate) fn new() -> Self {
        Self(Vec::new())
    }

    pub(crate) fn u8(&mut self, v: u8) -> &mut Self {
        self.0.push(v);
        self
    }

    pub(crate) fn fixed(&mut self, v: &[u8]) -> &mut Self {
        self.0.extend_from_slice(v);
        self
    }

    /// Writes a one-byte length and the bytes. Callers check the length.
    pub(crate) fn opaque8(&mut self, v: &[u8]) -> &mut Self {
        debug_assert!(v.len() <= u8::MAX as usize);
        self.0.push(v.len() as u8);
        self.0.extend_from_slice(v);
        self
    }

    pub(crate) fn u64(&mut self, v: u64) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }

    /// Writes a two-byte length and the bytes. Callers check the length.
    pub(crate) fn opaque16(&mut self, v: &[u8]) -> &mut Self {
        debug_assert!(v.len() <= u16::MAX as usize);
        self.0.extend_from_slice(&(v.len() as u16).to_be_bytes());
        self.0.extend_from_slice(v);
        self
    }

    /// Writes a three-byte length and the bytes. Callers check the length.
    pub(crate) fn opaque24(&mut self, v: &[u8]) -> &mut Self {
        debug_assert!(v.len() < 1 << 24);
        self.0
            .extend_from_slice(&(v.len() as u32).to_be_bytes()[1..]);
        self.0.extend_from_slice(v);
        self
    }

    pub(crate) fn finish(self) -> Vec<u8> {
        self.0
    }
}

pub(crate) struct Reader<'a> {
    what: &'static str,
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) fn new(what: &'static str, bytes: &'a [u8]) -> Self {
        Self { what, rest: bytes }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.rest.len() < n {
            return Err(malformed(self.what, "truncated"));
        }
        let (head, tail) = self.rest.split_at(n);
        self.rest = tail;
        Ok(head)
    }

    pub(crate) fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn fixed<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    pub(crate) fn opaque8(&mut self) -> Result<&'a [u8]> {
        let n = self.u8()? as usize;
        self.take(n)
    }

    pub(crate) fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.fixed()?))
    }

    pub(crate) fn opaque16(&mut self) -> Result<&'a [u8]> {
        let n = u16::from_be_bytes(self.fixed()?) as usize;
        self.take(n)
    }

    pub(crate) fn opaque24(&mut self) -> Result<&'a [u8]> {
        let [a, b, c] = self.fixed()?;
        self.take(u32::from_be_bytes([0, a, b, c]) as usize)
    }

    pub(crate) fn finish(self) -> Result<()> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(malformed(self.what, "trailing bytes"))
        }
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0xf) as usize] as char);
    }
    out
}

/// Parses lowercase hex of exactly `N` bytes.
pub(crate) fn unhex<const N: usize>(what: &'static str, s: &str) -> Result<[u8; N]> {
    let bytes = s.as_bytes();
    if bytes.len() != N * 2 {
        return Err(malformed(what, format!("expected {} hex digits", N * 2)));
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        _ => Err(malformed(what, "not lowercase hex")),
    };
    let mut out = [0u8; N];
    for (i, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        out[i] = (digit(pair[0])? << 4) | digit(pair[1])?;
    }
    Ok(out)
}

pub(crate) fn random<const N: usize>() -> crate::Result<[u8; N]> {
    let mut out = [0u8; N];
    getrandom::getrandom(&mut out).map_err(|_| crate::Error::Random)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trip() {
        let bytes = [0x00, 0x7f, 0xff, 0x10];
        assert_eq!(hex(&bytes), "007fff10");
        assert_eq!(unhex::<4>("t", "007fff10").unwrap(), bytes);
        assert!(unhex::<4>("t", "007FFF10").is_err());
        assert!(unhex::<4>("t", "007fff1").is_err());
    }

    #[test]
    fn reader_rejects_truncation_and_trailing_bytes() {
        let mut r = Reader::new("t", &[3, 1, 2]);
        assert!(r.opaque8().is_err());
        let mut r = Reader::new("t", &[1, 9, 0]);
        assert_eq!(r.opaque8().unwrap(), &[9]);
        assert!(r.finish().is_err());
    }

    #[test]
    fn wide_lengths_round_trip() {
        let long = vec![7u8; 70_000];
        let mut w = Writer::new();
        w.u64(0x0102_0304_0506_0708)
            .opaque16(&[1, 2])
            .opaque24(&long);
        let bytes = w.finish();
        assert_eq!(&bytes[..8], &[1, 2, 3, 4, 5, 6, 7, 8]);
        let mut r = Reader::new("t", &bytes);
        assert_eq!(r.u64().unwrap(), 0x0102_0304_0506_0708);
        assert_eq!(r.opaque16().unwrap(), &[1, 2]);
        assert_eq!(r.opaque24().unwrap().len(), 70_000);
        r.finish().unwrap();
        assert!(Reader::new("t", &[0, 0, 5, 1]).opaque24().is_err());
    }
}

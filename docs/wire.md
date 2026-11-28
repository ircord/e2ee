# IRCord end-to-end encryption: wire specification

Version 1, experimental. This document is the reference for every byte the
core reads or writes. It covers encrypted direct messages (phase 1). It has
not been reviewed; the design it implements was agreed in
[ircord/issues#19](https://github.com/ircord/issues/issues/19).

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## 1. Overview

- **Protocol.** Messaging Layer Security (MLS, [RFC 9420]) version 1.0 with
  one cipher suite, `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`
  (0x0003).
- **Conversations.** A direct message (DM) is an MLS group whose members are
  the devices of exactly two accounts.
- **Identity.** Each account has one Ed25519 identity key. It signs a
  certificate for each of the account's devices. A device's certificate is
  its MLS credential.
- **Transport.** Application messages travel over IRC, one per `PRIVMSG`, in
  the `+ircord/e2ee` client tag (section 5). Key packages, Welcomes and
  commits travel through the backend's key directory and group log, which
  store them as opaque bytes (section 7).

The server never holds a private key and cannot read or alter message
content without detection. Once a device has pinned an account's identity
key (section 4), the server cannot add a device of that account that the
device accepts. Before that, on first contact, the device takes the
identity key the server presents: only comparing security codes (4.1)
detects a server that substituted its own.

## 2. Notation

- Integers are unsigned and big-endian.
- `opaque8` is a one-byte length followed by that many bytes.
- `hex` is lowercase hexadecimal; `base64url` is RFC 4648 section 5
  without padding, and only the canonical encoding is accepted (no padding,
  no non-zero trailing bits).
- A *signature with label* `L` over `body` is Ed25519 (RFC 8032, verified
  strictly) over `L || 0x00 || body`, where `L` is the ASCII label given.

## 3. Accounts and devices

**Account name.** The services account the IRC network reports in the
`account` tag, case-folded the way the network reports it. 1 to 64 bytes of
UTF-8 with no whitespace and no control characters.

**Device id.** 16 random bytes, fixed for the life of the device. Written as
32 hex digits in JSON and APIs.

### 3.1 Device certificate

```
struct {
    uint8  version = 1;
    opaque8 account;
    opaque identity_key[32];   // Ed25519 public key of the account
    opaque device_id[16];
    opaque device_key[32];     // Ed25519 public key of the device
    opaque signature[64];
} DeviceCertificate;
```

`signature` is a signature with label `ircord-e2ee/1 device certificate`,
made with the identity key, over every preceding field as encoded. A parser
MUST reject an unknown version, a malformed account, trailing bytes, and a
signature that does not verify under `identity_key`.

A valid certificate says only that `identity_key` vouches for the device.
Whether `identity_key` is the right key for `account` is decided by the
trust rules in section 4.

### 3.2 Certificate request

A device that has no certificate yet asks an approved device of its account
for one:

```
struct {
    uint8  version = 1;
    opaque8 account;
    opaque device_id[16];
    opaque device_key[32];
    opaque signature[64];
} CertificateRequest;
```

`signature` is a signature with label `ircord-e2ee/1 certificate request`,
made with the device key, over the preceding fields: proof that the
requester holds the device key. The certifying device MUST check it and MUST
check that `account` is its own account.

How the request and the certificate travel between the two devices (the
approval handshake, with its QR code or short code) is not part of this
version of the specification.

## 4. Trust

Each device keeps, per account, the identity key it has pinned and whether
the person verified it.

1. **Own account.** A device pins its own identity key when it gets its
   certificate. A leaf of its own account with another identity key is an
   identity change.
2. **First contact.** The first identity key a device sees for another
   account, in a key package, a Welcome or the key directory, is pinned
   (trust on first use). It is pinned only if the operation that presented it
   succeeds.
3. **Change.** Any other identity key for a pinned account is an identity
   change. The device MUST refuse the operation and report it. Only after the
   person acknowledges the change does the client replace the pin; the
   verified mark is cleared, and the device forgets its DMs with that
   account, whose devices belong to the old identity. A new DM replaces each.
4. **Leaf check.** A leaf (in a key package, a Welcome's tree, an Add, an
   Update, or a commit's update path) is acceptable only if its credential is
   a basic credential whose identity is a valid device certificate
   (section 3.1), the certificate's `device_key` equals the leaf's signature
   key, and the certificate's identity key passes rules 1 to 3.

### 4.1 Security code

For verification in person or over another channel. For each account:

```
fingerprint = SHA-256("ircord-e2ee/1 fingerprint" || 0x00 || uint8(len(account)) || account || identity_key)
```

With `lo` and `hi` the two fingerprints in byte order:

```
digest = SHA-512("ircord-e2ee/1 security code" || 0x00 || lo || hi)
```

- **Digits.** For `i` in 0..12, the 5 bytes `digest[5i .. 5i+5]` as an
  integer, modulo 100000, written as 5 digits with leading zeros. The code is
  the 12 groups joined by single spaces: 60 digits.
- **QR code.** The text `ircord-e2ee:1:` followed by the hex of
  `digest[0..32]`. A scanning client compares it with its own exactly.

Both sides compute the same code. One verification covers every device the
account certifies now or later; it does not survive an identity change.

## 5. The `+ircord/e2ee` tag

An encrypted event is one IRC line:

```
@+ircord/e2ee=<envelope>;+ircord/client-id=<id> PRIVMSG <target> :[encrypted message - open IRCord to read]
```

The body is that fixed placeholder, so clients that cannot decrypt show that
something arrived. Everything that must stay in history is a `PRIVMSG`.

### 5.1 Envelope

```
envelope = "1" "." class "." base64url(MLSMessage)
class    = "m" / "a"
```

- `1` is the envelope version. A parser MUST reject any other.
- `m` marks a message (counted as unread, pushed); `a` an auxiliary event:
  reaction, edit, delete or control (not counted, not pushed).
- The MLSMessage is a `PrivateMessage` carrying an application message.
  Handshake messages MUST NOT be sent in the tag.
- The envelope is at most 4096 characters; a receiver rejects anything
  longer, so a sender MUST NOT use a budget above that. It contains no
  characters that IRC tag values escape.

### 5.2 Binding the class

The class is in the clear for the backend's sake, so it is also bound into
the message: the MLS `authenticated_data` of every application message is
the ASCII envelope prefix without its trailing dot, `1.m` or `1.a`. A
receiver MUST reject a message whose authenticated data differs from the
class it arrived under, and one whose payload type (section 6) does not
match the class.

### 5.3 Budget and splitting

The backend accepts 4,094 bytes of tags per line. Clients use at most 3,840
characters for this tag by default. A payload too long for one line is
split into parts (section 6.3); each part is its own MLS message and its own
line. The core bounds each part's payload at

```
floor((floor((budget - 4) * 3 / 4) - 256) / 64) * 64 - 64
```

bytes, which is 2,496 bytes at the default budget: under the measured
framing of 126 bytes plus padding to 64 bytes, with room to spare. It also
checks each encoded envelope against the budget after encryption.

### 5.4 Receiving

A receiver:

1. parses the envelope (5.1) and the MLSMessage;
2. finds the group by the `PrivateMessage`'s group id, in the clear;
3. decrypts it with MLS. A device's own messages, echoed back, cannot be
   decrypted again and are reported as its own. That report rests on sender
   data any member can write, so it is not authenticated and MUST NOT change
   any state;
4. checks the authenticated data (5.2);
5. takes the sender's certificate from the leaf the message was verified
   against, in the message's own epoch (not the leaf at that index now,
   which may have been reused), checks its identity key against the current
   pin (section 4), and MUST check that its account equals the IRC `account`
   tag of the line;
6. parses the payload (section 6) and checks its type against the class.

Any failure rejects the line and leaves the device's state unchanged. MLS
deletes each message key after use, so a ciphertext decrypts once per
device. The client stores the plaintext itself.

## 6. Payload

The plaintext of each application message is a JSON object, UTF-8, at most
4096 bytes as received.

| Field | Type | |
|---|---|---|
| `v` | number | Payload version, `1`. Others are rejected |
| `id` | string | 16 random bytes as 32 hex digits, made by the sender |
| `t` | string | `msg`, `react`, `edit`, `delete` or `control` |
| `part` | object | Optional: `{"i": index, "n": count}` (6.3) |

Fields by type:

| `t` | Class | Fields |
|---|---|---|
| `msg` | `m` | `text` (string); optional `kind` (`message`, the default, or `action`); optional `reply` (an `id`); optional `attachments` (list); optional `gif` |
| `react` | `a` | `target` (an `id`), `emoji` (string), optional `remove` (boolean, default false) |
| `edit` | `a` | `target`, `text` |
| `delete` | `a` | `target` |
| `control` | `a` | `op`: `encryption-on` or `encryption-off` |

An attachment is `{url, key, sha256, name, mime, size, width?, height?}`:
the file is encrypted by the client before upload with `key`
(base64url); `sha256` is the hex SHA-256 of the encrypted file. A `gif` is
`{url, width?, height?, title?}`. The file encryption scheme itself is
outside this version.

Unknown fields are ignored. Writers emit the fields above only, in the order
shown by the test vectors, and omit optional fields at their defaults.

### 6.1 References

`reply` and `target` refer to a payload's `id`, never to the server's
`msgid`, so a server cannot re-point them. Clients MUST check that an edit's
or delete's `target` was written by the same account as the event, using the
MLS sender of both.

### 6.2 Control events

`encryption-on` is sent when a person starts an encrypted conversation;
`encryption-off` when one turns it off. Both are signed by MLS like any
message; a server cannot forge either.

### 6.3 Parts

Only `msg` and `edit` payloads are split. All parts share the `id`; part `i`
of `n` (counting from 0, `2 <= n <= 16`) carries a slice of `text`, cut at a
character boundary. Only part 0 carries `reply`, `attachments` and `gif`;
every other field is the same in every part. A payload that is too long but
has no text to split is an error, not an empty send.

The receiver collects parts by (group id, sender's account, sender's device
id, `id`), from the sender's certificate: device ids are unique only within
an account. When all `n` have arrived, it joins the text slices in order. It
MUST reject a duplicate part, a part whose `n` differs from an earlier one,
and a part whose fields other than `text`, `part`, `reply`, `attachments`
and `gif` differ from the first part received. A device keeps at most 64
incomplete messages and drops the oldest.

## 7. MLS profile

| Setting | Value |
|---|---|
| Cipher suite | 0x0003 only |
| Credential | basic, identity = device certificate (3.1) |
| Group id | 16 random bytes, fixed for the life of the group |
| Ratchet tree | in the Welcome (`ratchet_tree` extension) |
| Padding | application messages padded to a multiple of 64 bytes |
| Handshake messages sent | as `PrivateMessage` |
| Handshake messages accepted | `PrivateMessage` or `PublicMessage` |
| Past epochs kept | 5 |
| Leaf capabilities | cipher suite 0x0003, basic credentials, `last_resort` extension |
| Proposals accepted in a commit | Add, Remove, Update only, inline, from a member |

### 7.1 Key packages

Each device publishes single-use key packages, and one reusable key package
with the `last_resort` extension for when those run out. Their leaves pass
the leaf check (4, rule 4).

### 7.2 Starting a DM

The starter's client fetches a key package for each device of the peer and
of its own account, creates a group with a random id, adds every device in
one commit, and posts the commit, the Welcome and the group info to the
group log. It then sends an `encryption-on` control event. The starter
rejects key packages from a third account, two for one device, and one for
itself, and requires at least one device of the peer.

A device joining from a Welcome MUST check every leaf in the tree (4, rule
4) and MUST refuse the group unless the leaves belong to its own account and
exactly one other, with no device twice.

### 7.3 Commits and the group log

The group log accepts a commit only if it names the group's current epoch
(compare and swap). A device that made a commit holds it pending: when the
log accepts it, the device merges it; when another commit won the epoch, the
device drops its own, applies the winner, and retries.

Applying another device's commit, a device MUST check every Add's leaf, every
Update's leaf, and the update path's leaf (4, rule 4); MUST refuse a commit
that adds an account other than the two in the DM, that changes the device
an Update or the update path names, that adds a device already in the
group, or that carries any other proposal type;
and MUST refuse external commits in this version.

Devices commit a self-update about once a week and after any removal, which
gives post-compromise security.

## 8. Errors and state

Every operation either succeeds and hands the host a new state blob, or
fails and leaves the device as it was. The state blob is opaque to the host
and holds the device's secret keys; its format is internal to the core.

The host MUST make the new blob durable before it transmits anything the
same operation returned (a tag value, a commit, a Welcome). Otherwise a
crash can bring back an older ratchet state, which reuses spent message
keys and can fork the group.

## 9. Not in this version

- The device approval handshake and identity reset messages.
- Encrypted groups (phase 2), and external commits.
- Recovery keys, server-side key backup and history archives: by design
  there are none.
- Revocation of a single device other than by removing it from groups.
- The attachment encryption scheme.

## 10. Test vectors

`test-vectors/` holds the vectors that both the native and the wasm build
check with the same code (`crates/core/src/test_vectors.rs`): certificates
and requests from fixed seeds, envelopes, payloads and their canonical form,
part splitting, security codes, and a DM transcript made natively that the
other build replays from the receiving device's saved state.

[RFC 9420]: https://datatracker.ietf.org/doc/html/rfc9420

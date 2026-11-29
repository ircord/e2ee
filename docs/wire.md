# IRCord end-to-end encryption: wire specification

Version 3, experimental. This document is the reference for every byte the
core reads or writes. Version 1 covered encrypted direct messages (phase 1).
Version 2 adds encrypted groups of several accounts, members on any IRCord
server of one IRC network, signed device lists, and the handshake objects
that carry key packages, commits and Welcomes over IRC (section 11).
Version 3 puts the identity key on every approved device: the approval
with a code (3.2.1) now hands it over, and a device can be added with a
passkey instead of a code (section 12). No byte layout of version 2
changes; message envelopes stay `1.m` and `1.a`. Which devices a device
adds, removes and signs into its own list is one algorithm, admission
(7.4.5), which takes the server's answers as they arrived; it changes no
byte layout either, and no rule for which commits a device accepts. A
desktop app can turn a passkey on from a hand-off that carries a secret
from the server (12.5.1), a second hand-off version beside the first. It
has not been reviewed; the design it implements was agreed in
[ircord/issues#19](https://github.com/ircord/issues/issues/19).

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## 1. Overview

- **Protocol.** Messaging Layer Security (MLS, [RFC 9420]) version 1.0 with
  one cipher suite, `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`
  (0x0003).
- **Conversations.** A direct message (DM) is an MLS group whose members are
  the devices of exactly two accounts. A group is an MLS group of up to 32
  accounts and 128 devices, with a title and admins kept inside MLS
  (section 7.4).
- **Identity.** Each account has one Ed25519 identity key. It signs a
  certificate for each of the account's devices. A device's certificate is
  its MLS credential.
- **Transport.** Application messages travel over IRC, one per `PRIVMSG`, in
  the `+ircord/e2ee` client tag (section 5). Key packages, Welcomes and
  commits travel over IRC too, as handshake objects in `TAGMSG` lines
  (section 11), which the backends move and store as opaque bytes. Phase 1
  DMs keep their log in one backend's database (section 7.3).

The server never holds a private key and cannot read or alter message
content without detection. Once a device has pinned an account's identity
key (section 4), the server cannot add a device of that account that the
device accepts. Before that, on first contact, the device takes the
identity key the server presents: only comparing security codes (4.1)
detects a server that substituted its own.

An account that turns on a passkey for adding devices (section 12) also
relies on the pages that prompt for that passkey. The prompt runs on a page
the server serves, so a server that serves an altered page can take the
passkey's secret during any prompt and, with the copy it stores, the
identity key. A desktop app that turns a passkey on takes the passkey's
output from such a page, authenticated by a secret the server releases
only for an assertion of that passkey (12.5.1): it trusts the server the
same way, and anyone else needs the passkey itself, not only the account's
password or session. Whoever holds the identity key can add devices that
everyone accepts. Accounts that leave the passkey off are not affected.

## 2. Notation

- Integers are unsigned and big-endian.
- `opaque8`, `opaque16` and `opaque24` are a length of one, two or three
  bytes followed by that many bytes.
- `uint64` is eight bytes.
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

#### 3.2.1 Approval with a code

The request and the certificate travel between the two devices through the
backend's approval relay, which sees everything except the approval code:
20 uniformly random decimal digits that the new device shows, in groups of
five and as the QR code text `ircord-e2ee-approve:2:<digits>`, and that the
person carries to the approving device by scanning or typing. Two keys come
from the code's ASCII digits, each
`HKDF-SHA256(salt = 32 zero bytes, ikm = code, info)` of 32 bytes: `k_req`
with info `ircord-e2ee/1 approval request` and `k_hand` with info
`ircord-e2ee/1 approval handover`.

1. The new device posts `R || HMAC-SHA256(k_req, R)`, where `R` is its
   certificate request, to the relay mailbox `pending`, from its own device
   id. It posts it again every 8 minutes (the relay forgets after 10) and
   keeps showing the same code.
2. The approving device lists `pending`, takes the code from the person,
   and certifies only a request whose HMAC verifies under it. A server
   cannot make such a request without the code. It sends to the new
   device's id a 12-byte random nonce followed by the AES-256-GCM
   ciphertext, under `k_hand` and with no associated data, of the handover
   below, and removes the request from `pending`.
3. The new device opens only an answer sealed under its own code. It
   installs the certificate only if the identity key that signed it is the
   one the key directory publishes for the account, pins the verified
   identities, keeps the list of encrypted conversations (so that a server
   cannot make one look unencrypted on it), and installs the identity key
   only if it opens with its own device key and is the key that signed the
   certificate. It then
   publishes itself in the key directory. The approver adds it to each of
   its conversations with an ordinary commit and Welcome (7.4.5).

The handover is a JSON object; bytes in it are standard base64 with
padding, as the backend's JSON carries them:

```json
{"certificate": "<DeviceCertificate>",
 "identity": "<IdentityHandover>",
 "verified": [{"account": "bob", "identityKey": "<identity key>"}],
 "conversations": [{"conversationId": "…", "groupId": "<32 hex digits>",
                    "peer": "bob", "on": true, "by": "alice", "at": 1795841882000}],
 "deviceList": "<DeviceList>"}
```

| Field | |
|---|---|
| `certificate` | The new device's certificate (3.1) |
| `identity` | The account's identity key, sealed to the new device (below), from version 3. Every approved device holds it, so any of them can approve another, sign the device list and turn on a passkey (section 12). Approvers of version 2 leave it out |
| `verified` | The accounts whose identity the person verified (4.1), with the key verified |
| `conversations` | The account's encrypted conversations: the client's own id for the conversation, its group id as text (7.6) or empty when it has no group now, the other account, whether encryption is on, and who turned it on or off and when (milliseconds since 1970), both optional |
| `deviceList` | The newest list of the account (3.3) that the approving device checked, as it arrived; left out when it has none. Approvers of an earlier core leave it out. The new device records it as checked before it reads its own list from the server, verified under the identity key of its certificate: the anchor of 3.3 |

Unknown fields are ignored.

The identity key is sealed to the new device's own key, not only under the
code: a server that records the exchange could guess the 20-digit code
offline at leisure, which before version 3 gained it nothing but now would
gain the identity key. The approver seals the 32-byte seed of the identity
key (its RFC 8032 private key) with HPKE (RFC 9180, base mode, the suite of
12.5) to the X25519 form of the certificate request's `device_key`, the
Montgomery u-coordinate of the same point, which the request's own
signature and the code's HMAC already bind to the new device. The new
device opens it with the X25519 form of its device key: the first 32 bytes
of SHA-512 of the device seed, clamped as RFC 7748 does.

```
struct {
    uint8  version = 1;
    opaque enc[32];                // HPKE's encapsulated key
    opaque sealed[48];             // the seed and the 16-byte tag
} IdentityHandover;
```

The HPKE info is `ircord-e2ee/3 identity handover`, and the associated
data is the version byte, the identity key and the new device's
`device_key`. A device MUST refuse a handover that does not open, has
trailing bytes, or holds a seed whose public key is not the identity key of
its certificate.

Because every approved device holds the
identity key, any one of them that is compromised can certify devices that
everyone accepts; signing a device out (3.3) does not take the key back.

### 3.3 Device list

The identity key signs the list of the account's current devices, with a
counter that only goes up:

```
struct {
    uint8  version = 1;
    opaque8 account;
    opaque identity_key[32];
    uint64 counter;
    uint8  count;                      // 1 to 64
    opaque device_ids[16 * count];     // strictly ascending
    opaque signature[64];
} DeviceList;
```

`signature` is a signature with label `ircord-e2ee/2 device list`, made
with the identity key, over every preceding field. A parser MUST reject an
unknown version, a malformed account, a count of 0 or above 64, ids that are
not strictly ascending, trailing bytes, and a signature that does not verify
under `identity_key`.

A device holding the identity key signs a new list, with the counter one
above the highest it has seen, whenever a device is approved or signed out.
From version 3 several devices hold the identity key (3.2.1), so two of
them can sign the same counter at once. They converge by this rule: the
server keeps a list only in place of one with a lower counter. Signing a
list records nothing on the signing device; it records a list only by
checking it, like any receiver, once it reads it back as the server's
newest. When the server refuses its list, the device reads the newest
list, checks it, and signs the next counter with its own change applied on
top. A device that the newest list no longer names was signed out: it
signs no list and tells the person, and a pending approval it was making
fails.

The list a device signs comes from the newest list it checked of its own
account (steps 1 to 4 of 7.4.5, on its own directory), never from the
server's directory alone: a signed-out device keeps a valid certificate,
so a server that shows it again must not get it back into the list.

- If the answer's list is refused for any reason (7.4.5), the device
  signs nothing.
- With a checked list, it starts from that list, and adds itself if no
  list it checked named it before. If one did and the newest does not, it
  was signed out (above).
- Without any list, the device that created the account starts one from
  the device certificates its directory shows, each under the identity
  key. This is the only case in which the directory is a source, and it
  happens once per account: until the device sees its first list back, it
  signs the same devices again. A device that was added to the account (3.2.1,
  section 12) signs only itself and the devices it certified, and only once
  every other device the directory shows is one of those or one the person
  signed out on it; until then it waits for the creating device.
- A device added to the account (3.2.1, section 12) has recorded no list
  of its own account. It first records, as checked, the list its approver
  handed over (`deviceList`, 3.2.1) or the account record carries (12.4),
  verified under the identity key: the *anchor*. A list the server then
  shows with a lower counter is refused as older: a server cannot get the
  device to take a list older than its anchor. A code approver's anchor is
  the newest list it checked, from a live device. A passkey device's
  anchor is only as new as the account record the server serves, which
  may predate a sign-out (12.6). Without an anchor, a device added to the
  account takes only a list that names it, one signed after it existed;
  any other is refused as *unanchored* (7.4.5), and the device signs
  nothing from it. A client MUST NOT anchor a list the server shows. A
  device approved by an earlier core, which hands no list over, is listed
  by its approver (below) and then takes that list. A device added with a
  passkey whose account record carries no list waits until a device
  holding the identity key writes the record again (12.4); if no such
  device is left, it cannot join its own list, and the account starts
  fresh.
- To that it adds the devices it certified in the last 24 hours, and from
  it drops the devices the person signed out on it and those whose
  certificate the directory no longer shows: the directory only ever
  shrinks the list. If the result is the checked list, nothing is signed.
A receiver checks the list against its pin for the account (section 4) and
remembers the highest counter per account, a digest of that list and its
devices. It MUST refuse a list with a lower counter, and one with the same
counter but other contents. A device in a conversation that a newer list
no longer names is removed (7.4.5).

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
   change. In a DM, in the key directory and in a key package the device
   MUST refuse the operation and report it. In a group commit or a group's
   Welcome it MUST apply the change and report it instead (7.4.4), so that
   every device of the group reaches the same state. Only after the person
   acknowledges the change does the client replace the pin; the verified
   mark is cleared, and the device forgets its DMs with that account, whose
   devices belong to the old identity. A new DM replaces each. Groups are
   kept.
4. **Leaf check.** A leaf (in a key package, a Welcome's tree, an Add, an
   Update, or a commit's update path) is acceptable only if its credential is
   a basic credential whose identity is a valid device certificate
   (section 3.1), the certificate's `device_key` equals the leaf's signature
   key, and the certificate's identity key passes rules 1 to 3.
5. **Senders.** A message is accepted only from a device whose identity key
   matches the current pin. A device does not send into a group in which a
   device's identity key differs from a pin the person verified, until the
   person acknowledges the change.

### 4.2 One account on two IRCord servers

An account has one identity key on the whole network. Two IRCord servers
signed in to the same account would each hold their own identity for it,
which everyone else would see as an identity change. Version 2 detects this
and does not support it: a client whose own account's directory reply
(section 11.4, `d`) comes from another server with an identity key other
than its own MUST NOT publish keys or start conversations for the account,
and tells the person that encryption for the account is set up on that
other server. Encrypted chats are readable only through the first.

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
| `control` | `a` | `op`: `encryption-on`, `encryption-off` or `left` |

An attachment is `{url, key, sha256, name, mime, size, width?, height?}`:
the file at `url` is encrypted as section 6.4 describes, `key` is its file
key and `sha256` the hash of the encrypted file. `name`, `mime` and `size`
(in bytes), and an image's `width` and `height`, describe the file before
encryption. A `gif` is `{url, width?, height?, title?}`.

Unknown fields are ignored. Writers emit the fields above only, in the order
shown by the test vectors, and omit optional fields at their defaults.

### 6.1 References

`reply` and `target` refer to a payload's `id`, never to the server's
`msgid`, so a server cannot re-point them. Clients MUST check that an edit's
or delete's `target` was written by the same account as the event, using the
MLS sender of both.

### 6.2 Control events

`encryption-on` is sent when a person starts an encrypted conversation;
`encryption-off` when one turns it off in a DM. A group is always encrypted
and has no `encryption-off`. `left` is sent by a member leaving a group,
before its client parts the channel; an admin's client then removes the
member's devices (7.4.3). All three are signed by MLS like any message; a
server cannot forge any of them.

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

### 6.4 Encrypted files

A client encrypts each file it attaches before it uploads it, so the
server stores bytes it cannot read:

- **Algorithm.** AES-256-GCM (NIST SP 800-38D) with a 96-bit nonce, a
  128-bit tag and empty associated data.
- **Key.** 32 random bytes, made for this one file and never used to
  encrypt another. The attachment's `key` is its base64url: 43 characters.
- **Nonce.** 12 random bytes, made for this file.
- **Uploaded file.** The nonce, then the ciphertext, then the tag:
  `nonce[12] || ciphertext || tag[16]`, 28 bytes longer than the file.
- **Hash.** The attachment's `sha256` is the SHA-256 of the whole uploaded
  file (nonce, ciphertext and tag) as 64 lowercase hex digits.

A receiver downloads the file and MUST check, before decrypting, that the
lowercase hex of its SHA-256 equals `sha256` as text. It MUST reject the
file when they differ, when `key` is not 32 bytes in canonical base64url
(section 2), when the file is shorter than 28 bytes, or when decryption
fails, and show none of it. Because `key` and `sha256` travel
inside the signed, encrypted message, the server can neither read the file
nor replace it with another.

This is the Web Crypto `AES-GCM` algorithm with an `iv` of 12 bytes and the
default tag length; the core's `seal_file` and `open_file` implement it.

## 7. MLS profile

| Setting | Value |
|---|---|
| Cipher suite | 0x0003 only |
| Credential | basic, identity = device certificate (3.1) |
| Group id | 16 random bytes, fixed for the life of the group; as text, 7.6 |
| Ratchet tree | in the Welcome (`ratchet_tree` extension) |
| Padding | application messages padded to a multiple of 64 bytes |
| Handshake messages sent | as `PrivateMessage` |
| Handshake messages accepted | `PrivateMessage` or `PublicMessage` |
| Past epochs kept | 5 in a DM, 16 in a group |
| Leaf capabilities | cipher suite 0x0003, basic credentials, the `last_resort` extension and the group settings extension (0xF2EE) |
| Group context extensions | none in a DM; in a group, `required_capabilities` naming 0xF2EE, and the group settings (7.4.1) |
| Proposals accepted in a commit | Add, Remove, Update only, inline, from a member; in a group also GroupContextExtensions |

### 7.1 Key packages

Each device publishes single-use key packages, and one reusable key package
with the `last_resort` extension for when those run out. Their leaves pass
the leaf check (4, rule 4). A key package travels as the bare `KeyPackage`
structure of RFC 9420, not wrapped in an MLSMessage. Version 2 key packages
list the group settings extension (0xF2EE) among their capabilities; a
device whose key packages predate it can join DMs but not groups until it
publishes new ones.

Version 2 key packages also have the lifetime `not_before = 0`,
`not_after = 2^64 - 1`: valid at any time. MLS implementations check a key
package's lifetime against the receiver's own clock when they process an
Add, so with an expiring key package the same commit could be accepted by
one member and refused by another whose clock differs, or who processes it
later. A group therefore takes only key packages with exactly this
lifetime (7.4.2, 7.4.3).

### 7.2 Starting a DM

The starter's client claims a key package for each device of the peer and
of its own account, and the starter adds the devices admission (7.4.5)
lets in from both answers: it creates a group with a random id, adds them
in one commit, and posts the commit, the Welcome and the group info to the
group log. It then sends an `encryption-on` control event. A key package of
a third account, a second one for one device, and one for the starter
itself are held back, and at least one device of the peer is required.

A device joining from a Welcome MUST check every leaf in the tree (4, rule
4) and MUST refuse the group unless the leaves belong to its own account and
exactly one other, with no device twice.

### 7.3 Commits and the group log

This section describes phase 1 DMs, whose log is one backend's database.
New DMs and all groups order their commits as section 7.5 describes.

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

### 7.4 Groups

#### 7.4.1 Group settings

A group carries one GroupContext extension of type 0xF2EE, in the private
range of RFC 9420:

```
struct {
    opaque8 account;
    opaque identity_key[32];
} Admin;

struct {
    uint8  version = 1;
    opaque8 title;                 // UTF-8, 0 to 128 bytes, no control characters
    Admin  creator;
    uint8  count;                  // 0 to 31
    Admin  admins[count];          // ascending by account, unique, not the creator's account
} GroupSettings;
```

A parser MUST reject an unknown version, a title that is not UTF-8, longer
than 128 bytes or holds a control character, a malformed account, more
than 31 admins, admins out of order or twice, an admin with the creator's
account, and trailing bytes. Neither server sees the title or the admins:
the group context is encrypted like everything else in MLS.

An admin is named by account and identity key together. The creator is
always an admin. When an account starts fresh, its new identity is no
admin: the role does not carry over.

A device that sees 0xF2EE in a Welcome's group context treats the group as
a group; without it, as a DM.

#### 7.4.2 Creating and joining

The creator's client claims a key package for each device of the people
it picks and of its own account, and the creator creates a group with a
random id, the settings extension (title, the creator, no further admins),
and `required_capabilities` naming 0xF2EE. It adds the devices admission
(7.4.5) lets in from each answer in one commit, which it merges at once,
and sends the Welcome (section 11); a person with no device let in is
left out and reported. Admission holds back a key package whose leaf does
not list 0xF2EE among its capabilities ("needs an update"), one with
another lifetime than 7.1's, a second one for one device and one for the
creator itself. The creator MUST refuse leaves of one account with two
identity keys, and MUST keep within 32 accounts and 128 devices.

A device joining from a Welcome MUST check every leaf (4, rule 4, with
changes applied and reported), MUST refuse a group without valid settings,
one device twice, one account with two identity keys, and more than 32
accounts or 128 devices.

#### 7.4.3 Who may change what

Every device applies the same rule to every commit in a group, from the
group state before the commit and the certificate of the committer's leaf
in that state:

- The *admins in the group* are the leaves whose account and identity key
  match the creator or an admin entry. If no leaf matches, the account and
  identity key of the leaf with the lowest index act as the only admin, so
  that a group whose admins are all gone can still be run.
- Adding a device of the committer's own account and identity key, and
  removing a device of the committer's own account, is open to every
  member. Every other Add and Remove needs an admin.
- Every Add's key package MUST have the lifetime of 7.1.
- A GroupContextExtensions proposal needs an admin. If it changes the
  creator or the admin entries, the committer MUST be the creator, or any
  admin when no leaf of the creator is left in the group. The new
  extensions MUST be exactly `required_capabilities` naming 0xF2EE (and no
  proposal or credential types) and valid group settings.
- Update proposals and update paths MUST NOT change the device a leaf
  names (as in 7.3), nor its identity key.
- After the commit, every account's leaves MUST share one identity key,
  and the group MUST hold at most 32 accounts and 128 devices.

A device that breaks the rule builds no commit: its core refuses. Every
other device refuses such a commit, so all devices agree.

Leaving: the member sends `left` (6.2) and parts; an admin's client
removes its devices. The creator hands the group over first (a settings
change naming another creator) or closes it.

#### 7.4.4 Identity changes in a group

An identity key in a group commit or Welcome that differs from the
device's pin does not reject it: the device applies it and reports the
account, the pinned key and the presented key. Rejecting it would make the
commit's validity depend on what each device had pinned, and the group
would split. The device keeps its pin until the person acknowledges the
change. Until then, messages from devices of the new identity are refused
(4, rule 5), and if the person had verified the old key, the device does
not send into the group.

An admin lets a person who started fresh back in with one commit that
removes the old identity's devices and adds the new identity's.

#### 7.4.5 Admission

Which devices of an account may be in a conversation is decided by one
algorithm, admission, from what a server returned about the account: a
key directory entry or a key package claim, as it arrived (its identity
key, its device list, the claimed key packages, and for the device's own
account the device certificates the directory shows). The server's label
for a device or a key package is never read. A device MUST add a device
of another account, or of its own, only if admission lets it in, and
MUST NOT take a device, a list or a key package that its client chose out
of a server's answer instead. This decides what a device builds, not
what it accepts: whether a commit is accepted is unchanged (7.4.3, 7.5),
so admission may use the device's pins, lists and clock.

For an account and an answer, in this order:

1. **Answered.** No answer: the list is *refused, unanswered*.
2. **Identity.** The answer's identity key, when present, must be 32
   bytes, and the list's identity key and the answer's must be one key.
   Against a pin (section 4; for the device's own account, its own
   identity key) that key must be the pin, else the list is *refused,
   identity changed*, and the change is reported as rule 3 of section 4
   says. Without a pin this is first contact (rule 2); keys that disagree
   then make the list *refused, invalid*.
3. **The list.** It must parse and verify (3.3), else *refused,
   invalid*. It must be the list of the account asked about, else
   *refused, other account*. Against the list recorded for the account
   it must not have a lower counter (*refused, older*), nor the same
   counter with other contents (*refused, conflicting*). For the device's
   own account, on a device added to it that recorded no list (no anchor,
   3.3), it must name the device, else *refused, unanchored*. Otherwise it is
   *checked*: the device records its counter, digest and devices, and at
   first contact pins the identity key.
4. **No list.** If the device recorded a list for the account, the list
   is *refused, withheld*. Otherwise the account *never published* one.
   Nothing of such an account is added: the key directory alone is never
   enough, and at first contact a server can always claim that no list
   exists.
5. **Key packages.** Each passes the leaf check (4, rule 4) under the
   account's identity key. Its device is the one its own certificate
   names, by account and device id. It is *ready* only when that
   certificate names the account asked about and a device of the checked
   list, once per device; for a group it must also support groups and be
   valid at any time (7.1). Every other package is held back with its
   reason (not listed, another account, another identity key, invalid,
   needs an update, a second package for one device), and holds back only
   itself. A package of the device itself is left out.
6. **Work.** For each conversation of the device that the account is in
   (for its own account, every one): the listed devices the conversation
   lacks, and the members the list no longer names. The account's own
   devices act at once. The other person in a DM, or an admin in a group
   (7.4.3), adds a device once 60 seconds passed since the gap was first
   seen, and removes one after 10 minutes, so that the account's own
   devices go first; other members do neither. A conversation where the
   account's devices are under another identity key is left to letting
   the person back in (7.4.4).

The calls that add devices (starting a DM, 7.2, or a group, 7.4.2,
adding devices or people, and letting a person back in) run admission on
each answer and add exactly the ready devices the conversation lacks.
Removing what a list dropped takes no server input: it removes the
members of the account that the list recorded in step 3 no longer names.
A device never admits itself (external commits, section 9): a removed or
stolen device still has a valid certificate and could otherwise come back
with a server's help.

What a server can still do: withhold a list, answer with an older one or
another account's, or not answer at all, which holds the account's new
devices back (the client says so) and adds, removes and signs nothing;
present an account the device never saw with any key and devices, which
is trust on first use as everywhere in this design, and which comparing
security codes (4.1) answers; and hide one of an account's own devices
from the directory, which a device holding the identity key then signs
out of the list (3.3), a denial of service only. And it can serve a device
added with a passkey an account record from before a sign-out, whose
older list that device then builds on (12.6).

#### 7.4.6 Rejoining

A device that lost step with a group (its state no longer follows the
commits) asks back in:

```
struct {
    uint8  version = 1;
    opaque group_id[16];
    uint64 epoch;                  // the last epoch the device had
    opaque24 key_package;          // a fresh KeyPackage, as in the key directory
    opaque signature[64];
} RejoinRequest;
```

`signature` is a signature with label `ircord-e2ee/2 rejoin request`, made
with the device key that the key package's leaf names, over every
preceding field. A member accepts a request only if the signature
verifies, the leaf passes the leaf check, its certificate's account is the
IRC account that sent the request, and the device is still in the group
under that account and device id. Its commit removes the stale leaf and
adds the key package, under the rule of 7.4.3: one of the account's own
devices, or else an admin. A member also refuses a request whose `epoch`
is not below the group's current epoch (the device is not behind), and one
whose key package's encryption key is already in the tree (the request was
answered already, and is replayed).

The requesting device accepts a Welcome for a group it already holds only
if all of these hold, and then replaces its state with it:

- it has a request outstanding for that group, and the Welcome is made
  for that request's key package (a newer request replaces an older one);
- the Welcome's sender is a leaf of the device's old state, with the same
  account, device id and identity key, and is a device of the requester's
  own account or an admin there (7.4.3);
- the Welcome's epoch is later than the old state's.

A device drops its outstanding request as soon as it applies a commit of
the group again. What it missed stays unread on that device. A member who
may readmit it could hand it a group of that member's own making; it learns
nothing it could not read as a member, and the device sees the group it
joined.

### 7.5 Candidate commits

Commits in new DMs and in groups travel over IRC (section 11), where no
single log decides which of two commits for one epoch counts. The IRC
server stamps every line with a time and a message id, and every receiver
sees the same pair for the same line, so devices order by that:

- **Position.** The position of a commit is the (time, message id) of the
  last chunk of its object as the IRC server stamped it (11.2), compared by
  time and then by message id as bytes.
- **Rule.** For each epoch, the *candidates* are the complete commits that
  name it. A device tries them in position order and applies the first one
  that its core accepts. All later candidates for that epoch are void.
- **Own commits.** A device that made a commit holds it pending, and treats
  it as one of the candidates: if a candidate before it is accepted, the
  device drops its own and applies that one; if it reaches its own first,
  it merges it. A device recognises its own commit by its bytes. A candidate
  whose sender data names this device but whose bytes are not its pending
  commit is not accepted.
- **Settling.** A backend offers a candidate to its devices 2 seconds after
  it arrived, so that a competitor stamped earlier but delivered later is
  among the candidates (lines of one connection arrive in order; the
  measured skew between connections was at most 8 ms).
- **Validity.** Whether a commit is accepted MUST depend only on the group
  state and the commit, never on what a device pinned or verified, nor on
  its clock: hence 7.4.4, and the key package lifetime of 7.1.
- **Local failures.** A candidate counts as refused only when the core
  refuses it. When the device fails on its own (its storage cannot save,
  or merging its own commit fails), it stops, unchanged, and tries the same
  candidates again later; it never goes on to the next one.
- **No log decides.** In a group, a device neither confirms its pending
  commit nor drops a commit it has sent on a backend's word: only the
  candidates do. It drops a commit that was never sent.

Messages encrypted in the next epoch can arrive before its commit has
settled; a client retries them after applying the commit. After time
offline, a client works through commits and messages in position order.

### 7.6 Group id as text

Wherever a group id appears as text, it is its 16 bytes as 32 lowercase hex
digits, the same form as device ids (section 3) and payload ids
(section 6). That covers JSON fields (`groupId`), the backend's API paths
(`/api/v1/e2ee/groups/{groupId}` and `/api/v1/e2ee/groups/{groupId}/commits`),
query parameters (`?groupId=`), and anything clients exchange with each
other. A reader MUST reject any other form, such as uppercase or base64url:
two clients that wrote the same group differently would use different group
logs. In the binary MLS structures the group id is its 16 bytes.

## 8. Errors and state

Every operation either succeeds and hands the host a new state blob, or
fails and leaves the device as it was. The state blob is opaque to the host
and holds the device's secret keys; its format is internal to the core.

The host MUST make the new blob durable before it transmits anything the
same operation returned (a tag value, a commit, a Welcome). Otherwise a
crash can bring back an older ratchet state, which reuses spent message
keys and can fork the group.

The core writes state format 4, which adds what admission (7.4.5) and the
signing rule (3.3) need: the devices of each recorded device list, and
for the device's own account whether a list ever named it, the newest
list of it the device checked (the anchor it hands over), the devices of
a list it signed and has not seen back, the devices it certified and
when, the devices the person signed out on it, and whether it created the
account. When each gap in a conversation was first seen
(7.4.5, step 6) is kept in memory only. Format 3 added the highest account
record counter the device has seen (12.4). The core opens a format 1 blob
with each of its groups a DM, and format 2 and 3 blobs as they are; their
recorded lists have no devices, which are filled in the first time the
same list is checked again. A format 1 to 3 blob that holds the identity
key is taken as the device that created the account, which it was in
every released version, and one that recorded a list of its own account
as named by it. It writes format 4 the next time it saves.

## 9. Not in this version

- Identity reset messages.
- External commits.
- One account on two IRCord servers (4.2): detected, not supported.
- IRC networks other than the backend's home network, and networks of
  several linked servers, whose time stamps the ordering rule (7.5) has not
  been checked against.
- Recovery keys, and backups of messages or history: by design there are
  none. The identity key may be stored sealed under a passkey, at the
  person's choice (section 12); without that, it lives only on devices.

## 10. Test vectors

`test-vectors/` holds the vectors that both the native and the wasm build
check with the same code (`crates/core/src/test_vectors.rs`): certificates
and requests from fixed seeds, envelopes, payloads and their canonical form,
part splitting, security codes, device lists, group settings and rejoin
requests (`groups.json`), handshake lines and objects (`handshake.json`),
group ids as text (`group-ids.json`), encrypted files from fixed keys and
nonces (`files.json`), passkey wraps and account records from fixed seeds,
PRF outputs, salts and nonces, with the cases a device must refuse
(`passkey.json`), passkey hand-offs to a fixed key, without and with a
hand-off secret, and identity handovers to a fixed device key
(`handoff.json`, sealed with fresh ephemeral keys each time it is
generated),
a DM transcript made natively by the version 1 core that the other build
replays from the receiving device's saved state, which is also the check
that a format 1 state opens, two devices' state saved by the version 2
core (`state-v2.json`), which the other build opens, uses, and adds a
passkey device from, two devices' state saved by the version 3 core with
the device list they recorded (`state-v3.json`), and admission from a pin,
the lists checked before and an answer, to the state of the account's list,
for every reason a list is refused and for first contact, and for a device
added with a passkey, from its anchor and the list it is shown, to what it
signs (`admission.json`). Admission of key packages is tested, not given as
vectors, since key packages are not deterministic.

## 11. Handshake transport

Everything except encrypted messages travels between backends as handshake
objects in `TAGMSG` lines. A `TAGMSG` has no body, so plain IRC clients
and phase 1 backends never show it. The backend builds and reads these
objects; every MLS object inside them stays opaque to it, except the group
id and epoch that the object header states (and MLS shows in the clear
anyway). Handshake lines never reach history, unread counts or push.

### 11.1 Lines

```
@+ircord/e2ee=h.<kind>.<transfer>.<index>.<count>.<data> TAGMSG <target>
```

- `h` marks a handshake line. Version 1 parsers reject it: `1` is the
  message envelope (5.1).
- `kind` is one letter from 11.4.
- `transfer` is 16 random bytes in base64url (22 characters), chosen by
  the sender for each object. A reply reuses the transfer of its request
  where 11.4 says so.
- `index` and `count` are decimal without leading zeros, `0 <= index <
  count <= 32`.
- `data` is base64url of one slice of the object, not empty.
- The whole tag value is at most 3,804 characters, which the phase 1
  capability self-test already proves a connection carries. A sender cuts
  an object into slices of 2,816 bytes, the last one shorter; an object is
  at most 32 slices, 90,112 bytes.
- A `TAGMSG` names at most `TARGMAX` targets (4 on Ergo); a Welcome to more
  accounts goes out on more lines.

### 11.2 Reassembly

A backend collects the chunks of one object by (the IRC `account` tag of
the line, kind, transfer). It MUST drop:

- a line without an `account` tag, and an object whose lines do not all
  carry the same one;
- a chunk whose `count` differs from an earlier chunk of the transfer, and
  a transfer with two different chunks for one index (an identical repeat
  is ignored);
- a transfer not complete 60 seconds after its first chunk;
- a transfer it completed before (an object sent again after a dropped
  connection keeps its transfer).

The object is the concatenation of the slices in index order. The account
tag goes with it to the device, which checks certificates against it as it
does for messages (5.4, step 5). The position of the object is the server
time (milliseconds) and the `msgid` tag of its last chunk to arrive.

### 11.3 Common fields

```
struct {
    uint8  present;                // 0 or 1
    // if present = 1:
    uint64 time;                   // server time, milliseconds since 1970
    opaque8 msgid;
    opaque8 account;               // the IRC account that sent the original
} Origin;
```

`Origin` is empty (`present = 0`) when an object is sent live. A backend
that answers a log request (`l`) resends commits and Welcomes with the
position and account of the line it originally received.

### 11.4 Objects

| Kind | Object | Sent to | Answered by |
|---|---|---|---|
| `q` | DirectoryRequest | the account's name | `d` |
| `d` | DirectoryReply | the requester, same transfer | |
| `c` | CommitObject | the conversation: the channel, or the other person in a DM | |
| `w` | WelcomeObject | each added account, up to `TARGMAX` names a line | `k` |
| `k` | WelcomeReceipt | the sender of the Welcome, same transfer | |
| `l` | LogRequest | one member at a time | `c` and `w`, with `Origin` |
| `j` | RejoinRequest (7.4.6) | the conversation | a member's commit |
| `n` | Notice | each conversation the account has encrypted | `q` from those who care |

```
struct {
    uint8  version = 1;
    opaque8 account;               // whose devices
} DirectoryRequest;

struct {
    opaque16 certificate;          // DeviceCertificate (3.1)
    opaque16 key_package;          // KeyPackage (RFC 9420 section 10)
} DirectoryEntry;

struct {
    uint8  version = 1;
    opaque8 account;
    opaque8 server;                // the answering IRCord server's host name, 1 to 253 bytes
    uint8  status;                 // 0 found, 1 no encryption for this account here
    // if status = 0:
    opaque identity_key[32];
    opaque16 device_list;          // DeviceList (3.3)
    uint8  count;                  // 1 to 64
    DirectoryEntry entries[count];
} DirectoryReply;

struct {
    uint8  version = 1;
    opaque group_id[16];
    uint64 epoch;                  // the epoch the commit applies to
    Origin origin;
    opaque24 commit;               // the MLS commit (MLSMessage)
} CommitObject;

struct {
    uint8  version = 1;
    opaque group_id[16];
    uint64 epoch;                  // the epoch the Welcome opens
    uint8  kind;                   // 0 DM, 1 group
    opaque8 replaces;              // empty, or the 16-byte id of the DM it replaces
    Origin origin;
    opaque24 welcome;              // the MLS Welcome (MLSMessage)
} WelcomeObject;

struct {
    uint8  version = 1;
    opaque group_id[16];
    uint64 epoch;
} WelcomeReceipt;

struct {
    uint8  version = 1;
    opaque group_id[16];
    uint64 from_epoch;
} LogRequest;

struct {
    uint8  version = 1;
    uint8  what;                   // 1 device list changed, 2 identity changed
    uint64 counter;                // the new device list's counter
} Notice;
```

A parser MUST reject an unknown version, an unknown `status`, `kind` or
`what`, `replaces` of a length other than 0 or 16 or set on a group, a
malformed account, a `server` of 0 or more than 253 bytes, an `Origin`
with `present` other than 0 or 1, and trailing bytes. Every `DirectoryEntry`
names a device of the list, at most once. The device, not the backend,
checks what the objects hold: certificates, the device list against its
pin, and the key packages.

`kind` and `replaces` in a Welcome are hints for the backend and the
invitation card: a device decides DM or group from the group context
(7.4.1). When both sides of a DM start a new one at once, the Welcome with
the earlier position wins.

### 11.5 Timing and retries

- A sender counts an object as sent when all its chunks came back as
  echoes; after a dropped connection it sends the whole object again under
  the same transfer.
- `q` and `l` are tried three times, 8 seconds apart; then the client
  hears that the other server did not answer.
- The sender of a Welcome keeps it until a receipt arrives, and retries
  after 1, 5 and 30 minutes, then hourly, and at once when the account is
  next seen online, for 30 days.
- A backend that reconnects sends `l` for each of its groups, to one
  member after another until one answers. Each backend keeps a group's
  last 1,000 commits.
- A backend answers at most 10 directory requests a minute from one
  account; beyond that it hands out the last-resort key packages.
- Handshake chunks go out behind the person's own messages, at most 5 in a
  burst and then 2 a second.

A server that reorders, drops or re-stamps lines can stall or split a
conversation. It cannot read or forge anything; a device that ends up on
the wrong side asks back in (7.4.6).

## 12. Adding a device with a passkey

A device that holds the identity key can seal the key's seed under a secret
that only one of the account's passkeys can produce, the output of the
WebAuthn PRF extension, and the server stores the sealed copy. A new
device asks the passkey for the same output, opens the copy, and certifies
itself, with no other device at hand. The server stores bytes it cannot
open and vouches for nothing. This is an alternative to the approval with a
code (3.2.1), which stays as it is, and it is off until the person turns it
on for a passkey. Section 1 states what it costs.

Getting into existing conversations still takes a member's commit (7.4.5),
and messages from before stay unreadable on the new device, as after a
code.

### 12.1 The passkey's secret

- The client asks for the PRF extension with `eval.first` set to the
  UTF-8 bytes of `ircord-e2ee/3 passkey unlock`, and with user verification
  required. The browser hashes that input with its own prefix before it
  reaches the authenticator. The output is 32 bytes.
- The output MUST NOT reach the server. The client removes the PRF result
  from the extension results before it sends a sign-in or registration
  response, and the challenge of a prompt made only for the secret is the
  client's own, with the signature discarded.
- A client decides by the result: a passkey that returns no output cannot
  add devices. The browser's capability flag is not a promise.

### 12.2 Passkey wrap

One per enabled passkey, made by a device that holds the identity key:

```
struct {
    uint8    version = 1;
    opaque8  account;
    opaque   identity_key[32];     // the public key the seed must match
    opaque16 credential_id;        // the passkey's WebAuthn credential ID, 1 to 1023 bytes
    opaque   salt[32];             // random, for this wrap
    opaque   nonce[12];            // random
    opaque   sealed[48];           // the 32-byte seed and the 16-byte tag
} PasskeyWrap;
```

`sealed` is AES-256-GCM of the identity key's 32-byte seed under the key
`HKDF-SHA256(salt = salt, ikm = PRF output, info = "ircord-e2ee/3 passkey
wrap")` of 32 bytes, with every field before `nonce`, as encoded, as the
associated data. A parser MUST reject an unknown version, a malformed
account, a credential ID of 0 or more than 1023 bytes, and trailing bytes.

A wrap does not change until its passkey is removed or the account starts
fresh, which removes it on the server.

### 12.3 Opening a wrap

A device opening a wrap MUST check, and install nothing unless all hold:

1. the wrap's `account` is the device's own account;
2. `identity_key` is the key the device has pinned for its own account,
   or, when it has none yet, the key the key directory publishes for it. A
   wrap of an identity from before a fresh start fails here;
3. the seal opens with the passkey's output;
4. the seed's Ed25519 public key equals `identity_key`.

A device without a certificate then certifies itself with the identity key
and pins it (4, rule 1). It reads the account's newest device list, checks
it (3.3), signs a new one that adds itself, opens the account record
(12.4), and publishes itself in the key directory, as an approved device
does.

### 12.4 Account record

What the approval with a code hands over besides the certificate, for a
device that has no approver: one per account, written by devices that hold
the identity key whenever it changes.

```
struct {
    uint8    version = 1;
    opaque8  account;
    opaque   identity_key[32];
    uint64   counter;              // only goes up, at most 2^53 - 1
    opaque   nonce[12];            // random
    opaque24 sealed;               // the JSON and the 16-byte tag
} AccountRecord;
```

`sealed` is AES-256-GCM of the record's JSON under the key
`HKDF-SHA256(salt = 32 zero bytes, ikm = identity seed, info =
"ircord-e2ee/3 account record")` of 32 bytes, with every field before
`nonce` as the associated data. Only devices holding the identity key can
read or write it. A parser MUST reject an unknown version, a malformed
account, a counter above 2^53 - 1 (so that every client holds it exactly),
a `sealed` shorter than 16 bytes or longer than 65,552, and trailing bytes.
A device MUST refuse a record of another account or identity key, one
whose JSON is not a JSON object of at most 65,536 bytes of UTF-8, and one
whose counter is below the highest it has opened. It writes each new
record with a counter one above the highest it has opened, and remembers a
counter only from a record it opened: a record the server refused raises
nothing, so the device can still read the server's record and merge. The
server keeps a record only in place of one with a lower counter.

The JSON holds `verified` and `conversations` exactly as in the code
handover (3.2.1), and `devices`, one entry for each device the account
added:

```json
{"verified": [{"account": "bob", "identityKey": "<identity key>"}],
 "conversations": [{"conversationId": "…", "groupId": "…", "peer": "bob", "on": true}],
 "devices": [{"deviceId": "<32 hex digits>", "added": "passkey",
              "passkey": "YubiKey", "at": 1795841882000}],
 "deviceList": "<DeviceList>"}
```

`deviceList` is the newest list of the account that the writing device
checked, as it arrived, in standard base64 with padding, as in the code
handover. The core sets it whenever it seals a record, unless the JSON
carries a newer list. Opening a record, the core records the list as its
anchor (3.3), verified under the identity key, and refuses a record whose
list is another account's or under another key. A device holding the
identity key writes the record again when the record's list is behind the
newest it checked, or missing, which opening the record reports, and when
it checks a newer list of its own account. Records written before this
field existed have none: a device added with a passkey from such a record
waits (3.3).

`added` is `first`, `code` or `passkey`; `passkey` is the passkey's name
when it was one; `at` is milliseconds since 1970. A device that rewrites
the record keeps the fields it does not know. How a device was added is
shown only on the account's own devices: it is not in the certificate, and
other people trust the identity key, not the way a device got it.

### 12.5 Desktop hand-off

A desktop app reaches a passkey only through a page in the system browser,
so the PRF output travels from that page to the app sealed to a key only
the app holds:

1. The app makes a one-time key pair: HPKE's `DeriveKeyPair` for
   DHKEM(X25519, HKDF-SHA256) from 32 random bytes. It adds the public key,
   in base64url (section 2), to the page address as `unlock`.
2. After the passkey prompt, the page seals the output and the credential
   ID to that key and adds the result, in base64url, to the app's callback
   as `unlock`.
3. The app opens it, and continues as in 12.3 with the wrap of that
   credential ID, fetched over its own session. To turn the passkey on
   instead, the hand-off must carry a hand-off secret (12.5.1).

```
struct {
    uint8    version;              // 1, or 2 with a hand-off secret
    opaque   enc[32];              // HPKE's encapsulated key
    opaque16 ciphertext;           // of HandoffContent, with the 16-byte tag
} PasskeyHandoff;

struct {
    opaque   prf[32];
    opaque16 credential_id;        // 1 to 1023 bytes
    select (PasskeyHandoff.version) {
        case 1: struct {};
        case 2: opaque secret[32]; // the hand-off secret (12.5.1)
    };
} HandoffContent;
```

The seal is HPKE (RFC 9180) in base mode with KEM 0x0020 (DHKEM(X25519,
HKDF-SHA256)), KDF 0x0001 (HKDF-SHA256) and AEAD 0x0003
(ChaCha20-Poly1305), the primitives of the MLS cipher suite, with info
`ircord-e2ee/3 passkey handoff` and as associated data the version byte
followed by the app's public key, so a hand-off of one version does not
open as the other. A parser MUST reject a version other than 1 and 2, a
credential ID of 0 or more than 1023 bytes, and trailing bytes, in both
structures. An app that opens a wrap takes either version and ignores the
secret. The app forgets the key pair once the hand-off is done.

The browser's history, other programs and the loopback port see only the
public key and the sealed bytes. The page is still the server's code
(section 1).

A hand-off is not authenticated as to its sender: anyone who learns the
app's public key, from the page address in a process list or the browser's
history, can seal a hand-off of their own to it. Therefore:

- The app accepts at most one hand-off for each key pair and forgets the
  key pair after it, or after a few minutes. The core's key pair opens
  once.
- The core keeps a hand-off's output inside: it opens a wrap, and seals
  one only from a hand-off that carried the secret the app expected, for
  the passkey it expected.
- The app uses the output of any other hand-off only to open a wrap that
  the server stores (12.3). A forged output then opens nothing.
- The app MUST NOT seal a wrap (12.2) under the output of a hand-off
  unless it carries the hand-off secret the app got for it (12.5.1): a
  forged output would seal the identity key under a secret its sender
  knows.
- The page sends the result only to the loopback callback the address
  names.

#### 12.5.1 Turning a passkey on from a desktop app

To seal a wrap, the app must know that the result came from a prompt of
the passkey being turned on, made by the person, and not from whoever read
the public key. The server, which serves that page anyway, releases a
secret only for a signed proof of that prompt:

1. Over its own session, the app asks the server for a hand-off for the
   passkey the person chose to turn on. The server makes an id and a
   random 32-byte secret, keeps them with that passkey's credential ID for
   a few minutes, and returns the id and the secret. The app adds the id,
   never the secret, to the page address.
2. The page, signed in to the account, gets a WebAuthn challenge for that
   id from the server and makes one prompt with it: `allowCredentials`
   names only the passkey of the hand-off, user verification is required,
   and the PRF extension is asked for as in 12.1. It removes the PRF
   result from the assertion (12.1) and sends the assertion for the id.
   The server returns the secret only for a valid assertion of the
   hand-off's credential, under that challenge, by a session of the same
   account, only once, and then forgets the secret. No address carries
   the secret.
3. The page seals the prompt's output, the credential ID and the secret to
   the app's key, as version 2.
4. The app opens the hand-off with the secret it got in step 1 and the
   credential ID of the passkey the person chose. The core compares the
   secrets in constant time and refuses a hand-off without a secret, with
   another one, or of another credential ID. The app then seals the wrap
   of that credential ID (12.2), uploads it, and then the account record
   (12.4), as the web client does.

The server's routes for steps 1 and 2 are not part of this specification.
The core needs only a secret that the page can have from nowhere but the
server, and that the server releases only as step 2 says.

What the secret proves: the hand-off was sealed by someone who, within the
hand-off's few minutes and before anyone else, signed the server's
challenge for this hand-off with the passkey being turned on, with user
verification, on the server's origin, signed in to the account. Someone
who learns the app's public key and the hand-off id, from a process list
or the browser's history, cannot seal a hand-off the app accepts without
that passkey, even with a session of the account.

What it does not prove:

- That the output is the one that prompt produced. Nothing signs the PRF
  output, so whoever made the assertion could seal another output. That is
  the person, or a page or program that controls their browser during the
  prompt, which could also take the output itself.
- Anything about the server. The server makes the secret, verifies the
  assertion and serves the page, so it can seal a hand-off of its choosing
  to the app. That gives it no more than an altered page does, which can
  take the output of any prompt (section 1).

### 12.6 What a server can do

- Withhold a wrap or the record: the passkey path fails, and the code and
  starting fresh remain.
- Serve an older record: the new device misses verification marks or
  encrypted conversations added since, until a device of the account that
  saw the newer one writes it again. Devices that saw a newer one refuse
  it. The new device also anchors that record's older device list (3.3),
  and may sign a device that was signed out since back into the list:
  only an approval with a code, from a live device, gives a fresh anchor.
- Serve either of two records written with the same counter: devices may
  differ until one of them writes the next.
- Serve a wrap of an older identity: refused (12.3).
- Read a wrap, the record, or the PRF output, or add a device: no, unless
  it serves altered pages (section 1), or, when a desktop app turns a
  passkey on, seals a hand-off of its own with the secret it made
  (12.5.1), which is the same power. Someone with a session of the
  account but not the passkey cannot get that secret.

[RFC 9420]: https://datatracker.ietf.org/doc/html/rfc9420

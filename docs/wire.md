# IRCord end-to-end encryption: wire specification

Version 2, experimental. This document is the reference for every byte the
core reads or writes. Version 1 covered encrypted direct messages (phase 1).
Version 2 adds encrypted groups of several accounts, members on any IRCord
server of one IRC network, signed device lists, and the handshake objects
that carry key packages, commits and Welcomes over IRC (section 11).
Message envelopes are unchanged: they stay `1.m` and `1.a`. It has not been
reviewed; the design it implements was agreed in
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

How the request and the certificate travel between the two devices (the
approval handshake, with its QR code or short code) is not part of this
version of the specification.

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
A receiver checks the list against its pin for the account (section 4) and
remembers the highest counter per account and a digest of that list. It MUST
refuse a list with a lower counter, and one with the same counter but other
contents. A device in a group that a newer list no longer names is reported
for removal (section 7.4.5).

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

The creator's client fetches a key package for each device of the people
it picks and of its own account, and creates a group with a random id, the
settings extension (title, the creator, no further admins), and
`required_capabilities` naming 0xF2EE. It adds every device in one commit,
which it merges at once, and sends the Welcome (section 11). The creator
MUST reject a key package whose leaf does not list 0xF2EE among its
capabilities ("needs an update"), one with another lifetime than 7.1's,
two for one device, one for itself, and
leaves of one account with two identity keys, and MUST keep within 32
accounts and 128 devices.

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

#### 7.4.5 Signed device lists and removals

When a newer device list (3.3) drops a device, the account's own devices
remove it from every group. If none does, an admin's client does.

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

The core of version 2 writes state format 2. It opens a format 1 blob as it
is, with each of its groups a DM, and writes format 2 the next time it
saves.

## 9. Not in this version

- The device approval handshake and identity reset messages.
- External commits.
- One account on two IRCord servers (4.2): detected, not supported.
- IRC networks other than the backend's home network, and networks of
  several linked servers, whose time stamps the ordering rule (7.5) has not
  been checked against.
- Recovery keys, server-side key backup and history archives: by design
  there are none.

## 10. Test vectors

`test-vectors/` holds the vectors that both the native and the wasm build
check with the same code (`crates/core/src/test_vectors.rs`): certificates
and requests from fixed seeds, envelopes, payloads and their canonical form,
part splitting, security codes, device lists, group settings and rejoin
requests (`groups.json`), handshake lines and objects (`handshake.json`),
group ids as text (`group-ids.json`), encrypted files from fixed keys and
nonces (`files.json`), and
a DM transcript made natively by the version 1 core that the other build
replays from the receiving device's saved state, which is also the check
that a format 1 state opens.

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

[RFC 9420]: https://datatracker.ietf.org/doc/html/rfc9420

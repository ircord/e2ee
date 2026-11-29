# IRCord encryption core

> **Experimental.** This is work in progress and has not had an outside
> security review. Do not rely on it to protect anything yet. Its design,
> agreed in [ircord/issues#19](https://github.com/ircord/issues/issues/19),
> calls for that review before the feature loses its experimental label.

The shared end-to-end encryption core for IRCord clients: one Rust library,
used natively by the [GPUI client](https://github.com/ircord/frontend-gpui)
and as WebAssembly by the [web client](https://github.com/ircord/frontend).
It holds the keys, runs [MLS (RFC 9420)](https://datatracker.ietf.org/doc/html/rfc9420)
through [OpenMLS](https://github.com/openmls/openmls), and reads and writes
the `+ircord/e2ee` message tag. It does no I/O of its own: the client moves
the bytes it produces to the IRCord backend and to IRC, and stores the state
blob it hands over.

It covers encrypted direct messages and groups: account identity keys,
device keys and certificates, signed device lists and the decision of
which devices may join a conversation (admission), MLS groups for DMs and
for groups of up to 32 accounts (with a title and admins inside MLS), the
ordering rule that settles competing commits on every device alike, rejoin
requests, the message envelope with splitting at the IRC tag budget,
payloads, security codes for verification, the handshake objects the
backends carry over IRC, and a storage interface. A device approved by
this version also receives the account's identity key. A person can add a
device with a passkey instead of a code from another device: the identity
key sealed under a secret only that passkey produces (the WebAuthn PRF
extension), and an account record sealed under the identity key, are what
a server may store, and only when the person turns a passkey on. There is
no recovery key, no message backup and no history archive.
Two IRCord servers signed in to one account are detected, not supported.

The wire format is specified in [docs/wire.md](docs/wire.md).

## Layout

```
crates/core     ircord-e2ee: the core, no I/O
crates/native   ircord-e2ee-native: the core plus file storage, for native clients
crates/wasm     ircord-e2ee-wasm: JavaScript bindings (wasm-bindgen)
test-vectors    vectors that the native and the wasm build both check
docs/wire.md    the wire specification
fuzz            fuzz targets for the parsers (cargo-fuzz)
tools           the wasm toolchain container and its script
```

## Building and testing

Use the latest stable Rust.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
tools/wasm.sh
```

`tools/wasm.sh` runs clippy for `wasm32-unknown-unknown`, the wasm tests under
Node (the shared test vectors included), builds the web and Node packages
into `target/pkg/`, and runs a direct message between the wasm build and a
native device. Without the wasm toolchain installed, it runs in a container
built from `tools/wasm.Dockerfile` (Docker required).

Regenerate the test vectors after a deliberate wire change:

```sh
cargo run -p ircord-e2ee --example generate-vectors --features test-vectors
```

## Using it from JavaScript

```js
import init, { E2eeDevice } from "./pkg/web/ircord_e2ee_wasm.js";
await init();

// The core saves synchronously; keep the latest blob, and finish writing it
// before sending anything the same call returned.
let state = await loadFromIndexedDb();             // Uint8Array or null
let pending = Promise.resolve();
const store = { load: () => state, save: (s) => { state = s; pending = saveToIndexedDb(s); } };
const device = state ? E2eeDevice.open(store) : E2eeDevice.createAccount(store, "alice");

const keyPackages = device.keyPackages(10);        // publish to the key directory
// The account's device list: the core signs on top of the newest list it
// checked (the directory only removes devices); upload on "publish", then
// call again with the server's newest list. A device approved with a code
// first anchors the list its approver handed over (anchorDeviceList); opening
// the account record anchors the list the record carries.
const step = device.nextDeviceList(ownDirectory, Date.now());

// What the server returned about an account goes in as it arrived; the core
// decides which devices may be added (admit), and every adding call runs it.
const answer = { identityKey, deviceList, keyPackages: claimedPackages };
const { groupId, welcome, admissions } = device.startDm("bob", answer, ownClaim, Date.now());
const { tags } = device.encryptText(groupId, "hello");
await pending;                                     // durable before the lines go out
const received = device.receive(tagValue, accountTag);

// Groups: the creator's Welcome goes to every invited account.
const group = device.createGroup("Weekend plans", [{ account: "bob", answer }], ownClaim, Date.now());
// On every sync: what each account's list says about this device's
// conversations, and which of those this device acts on now.
const { work } = device.admit("bob", bobDirectory, Date.now());
// Each device settles an epoch from the candidate commits its backend
// collected, in the order the IRC server stamped them.
const { accepted, rejected } = device.applyCandidates(groupId, candidates);
```

Adding a device with a passkey (`docs/wire.md` section 12):

```js
// On a device that holds the identity key, once per passkey the person
// turns on; `prf` is the passkey's PRF output for passkeyPrfInput().
const wrap = device.sealPasskeyWrap(credentialId, prf);   // store on the server
// On a new device, after one passkey prompt:
const added = E2eeDevice.createFromPasskey(store, "alice", wrap, prf, directoryIdentityKey);
// A desktop app hands its one-time key to the browser page and opens the
// result once. That output only opens a wrap; it never seals one.
const key = new E2eeHandoffKey();                    // key.publicKey goes in the page address
const unlock = key.open(sealedFromThePage);          // the page called sealHandoff()
const app = E2eeDevice.createFromHandoff(store, "alice", wrapOf(unlock.credentialId), unlock, directoryIdentityKey);
// To turn a passkey on from a desktop app, the page also seals the hand-off
// secret the server gave the app (sealHandoffWithSecret); only that seals a wrap.
const turnOn = new E2eeHandoffKey();
const authenticated = turnOn.openWithSecret(sealedFromThePage, secretFromTheServer, chosenCredentialId);
const wrapToStore = app.sealPasskeyWrapFromHandoff(authenticated);
```

Errors are thrown as `Error` objects with a `code`, such as
`identity-changed`, `sender-mismatch` or `not-admitted` (with the
`admissions` that say why each device was held back).

## Licence

MIT, see [LICENSE](LICENSE).

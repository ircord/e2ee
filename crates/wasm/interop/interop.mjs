// A live direct message between the wasm build (here, in Node) and a native
// device (the interop-peer binary, over JSON lines). Run by
// `tools/wasm.sh interop`:
//
//   node interop.mjs <wasm-bindgen nodejs package dir> <interop-peer binary>
//
// Exits non-zero on the first mismatch.

import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { createRequire } from "node:module";
import path from "node:path";
import assert from "node:assert/strict";

const [pkgDir, peerBin] = process.argv.slice(2);
if (!pkgDir || !peerBin) {
  console.error("usage: node interop.mjs <pkg dir> <interop-peer>");
  process.exit(2);
}
const require = createRequire(import.meta.url);
const wasm = require(path.resolve(pkgDir, "ircord_e2ee_wasm.js"));

const hex = (b) => Buffer.from(b).toString("hex");
const unhex = (s) => new Uint8Array(Buffer.from(s, "hex"));

// The native device.
const child = spawn(peerBin, [], { stdio: ["pipe", "pipe", "inherit"] });
const replies = createInterface({ input: child.stdout })[Symbol.asyncIterator]();
async function native(op, args = {}) {
  child.stdin.write(JSON.stringify({ op, ...args }) + "\n");
  const { value, done } = await replies.next();
  if (done) throw new Error("the native peer exited");
  const reply = JSON.parse(value);
  if ("error" in reply) {
    const err = new Error(`native ${op}: ${reply.error}`);
    err.code = reply.code;
    throw err;
  }
  return reply.ok;
}

// The wasm device, with a state store kept in memory.
function memoryStore() {
  let state = null;
  return { load: () => state, save: (s) => { state = new Uint8Array(s); }, get: () => state };
}

let checks = 0;
function ok(cond, what) {
  assert.ok(cond, what);
  checks++;
}

const now = Date.now();
const aliceStore = memoryStore();
let alice = wasm.E2eeDevice.createAccount(aliceStore, "alice");
await native("create", { account: "bob" });
const bobDevice = await native("device");

// What an honest server answers about each account. The answer goes to
// the core as it arrived; the core picks the devices.
const bobKey = unhex(await native("identity_key"));
const bobList = unhex(await native("publish_list"));
const bobClaim = (kps) => ({ identityKey: bobKey, deviceList: bobList, keyPackages: kps.map(unhex) });

// Alice signs her own first list, from the certificates her directory shows.
let aliceList;
const aliceDirectory = (certificates) => ({
  identityKey: alice.identityKey, deviceList: aliceList, certificates,
});
function publishAlice(certificates) {
  const step = alice.nextDeviceList(aliceDirectory(certificates), now);
  ok(step.step === "publish", `alice signs a list (${step.step})`);
  aliceList = step.list;
  ok(alice.nextDeviceList(aliceDirectory(certificates), now).step === "current", "alice's list is current");
}
publishAlice([alice.certificate]);
const firstAliceList = aliceList;

// 1. Wasm starts a DM with the native device.
const bobKps = await native("key_packages", { n: 2 });
const started = alice.startDm("bob", bobClaim(bobKps.slice(0, 1)), null, now);
ok(started.added.length === 1 && started.added[0].deviceId === bobDevice.deviceId, "wasm added bob's listed device");
ok(started.admissions[0].list.state === "checked", "wasm checked bob's native-signed list");
const joined = await native("join", { welcome: hex(started.welcome) });
ok(joined.group === started.groupId && joined.peer === "alice", "native joined the wasm-made group");
const g = started.groupId;

async function wasmToNative(text) {
  const { tags } = alice.encryptText(g, text);
  let last;
  for (const tag of tags) last = await native("receive", { tag, account: "alice" });
  ok(last.kind === "message" && last.text === text, `native read ${JSON.stringify(text.slice(0, 20))}`);
  return tags.length;
}

async function nativeToWasm(text) {
  const tags = await native("encrypt", { group: g, text });
  let last;
  for (const tag of tags) last = alice.receive(tag, "bob");
  ok(last.kind === "message", "wasm got a whole message");
  ok(JSON.parse(last.payload).text === text, `wasm read ${JSON.stringify(text.slice(0, 20))}`);
  ok(last.sender.account === "bob", "sender is bob");
  return tags.length;
}

await wasmToNative("hello from wasm");
await nativeToWasm("hello from native");
await wasmToNative("ünïcödé ✓ 😀");
ok((await wasmToNative("long from wasm. ".repeat(400))) > 1, "long wasm message was split");
ok((await nativeToWasm("long from native. ".repeat(400))) > 1, "long native message was split");

// 2. Key updates in both directions.
const nativeCommit = await native("self_update", { group: g });
await native("confirm", { group: g });
const applied = alice.processCommit(unhex(nativeCommit.commit));
ok(applied.epoch === nativeCommit.epoch + 1, "wasm applied the native commit");
await wasmToNative("after the native key update");
const wasmCommit = alice.selfUpdate(g);
alice.confirmCommit(g);
const nativeApplied = await native("process_commit", { commit: hex(wasmCommit.commit) });
ok(nativeApplied.epoch === wasmCommit.epoch + 1, "native applied the wasm commit");
await nativeToWasm("after the wasm key update");

// 3. A wrong IRC account is refused on both sides.
const { tags: wrong } = alice.encryptText(g, "x");
await assert.rejects(native("receive", { tag: wrong[0], account: "mallory" }), (e) => e.code === "sender-mismatch");
checks++;
const nativeTags = await native("encrypt", { group: g, text: "y" });
assert.throws(() => alice.receive(nativeTags[0], "mallory"), (e) => e.code === "sender-mismatch");
checks++;

// 4. Security codes agree.
const code = alice.securityCode("bob");
ok(code.digits === (await native("security_code", { peer: "alice" })), "security codes match");
ok(hex(alice.pin("bob").identityKey) === (await native("identity_key")), "wasm pinned bob's identity key");

// 5. The wasm device restarts from its saved state and carries on.
alice.free();
alice = wasm.E2eeDevice.open(aliceStore);
await nativeToWasm("after the wasm restart");
await wasmToNative("still here");

// 6. The native device starts a DM with the wasm device.
const aliceKps = alice.keyPackages(1);
const started2 = await native("start_dm", {
  peer: "alice",
  theirs: { identityKey: hex(alice.identityKey), deviceList: hex(aliceList), keyPackages: [hex(aliceKps[0])] },
});
const joined2 = alice.joinDm(unhex(started2.welcome));
ok(joined2.groupId === started2.group && joined2.peer === "bob", "wasm joined the native-made group");
const t = await native("encrypt", { group: started2.group, text: "second conversation" });
ok(JSON.parse(alice.receive(t[0], "bob").payload).text === "second conversation", "second DM works");

// 7. Passkeys. A page in one build seals the prompt's result to the other
// build's one-time key, and that build adds a device from a wrap the first
// build made.
const prf = new Uint8Array(32).fill(7);
const cred = new TextEncoder().encode("credential-1");
const appKey = await native("handoff_key");
const aliceWrap = alice.sealPasskeyWrap(cred, prf);
ok(wasm.parsePasskeyWrap(aliceWrap).account === "alice", "wasm reads its own wrap");
const handedOff = wasm.sealHandoff(unhex(appKey), cred, prf);
const added = await native("add_from_handoff", {
  account: "alice", sealed: hex(handedOff), wrap: hex(aliceWrap), identity_key: hex(alice.identityKey),
});
ok(added.holdsIdentity && added.identityKey === hex(alice.identityKey), "native added a device from the wasm wrap");
ok(added.credential === hex(cred), "native opened the wasm hand-off");

const key = new wasm.E2eeHandoffKey();
const sealedBack = unhex(await native("seal_handoff", {
  public_key: hex(key.publicKey), credential: hex(cred), prf: hex(prf),
}));
const back = key.open(sealedBack);
ok(hex(back.credentialId) === hex(cred), "wasm opened the native hand-off");
ok(back.prf === undefined, "the hand-off's output stays inside the core");
assert.throws(() => key.open(sealedBack));
checks++;
const bobWrap = unhex(await native("passkey_wrap", { credential: hex(cred), prf: hex(prf) }));
const bobLaptop = wasm.E2eeDevice.createFromHandoff(memoryStore(), "bob", bobWrap, back, bobKey);
ok(bobLaptop.holdsIdentity && hex(bobLaptop.identityKey) === hex(bobKey), "wasm added a device from the native wrap");
const record = bobLaptop.openAccountRecord(unhex(await native("account_record", { json: '{"verified":[]}' })));
const recordJson = JSON.parse(record.json);
ok(record.counter === 1 && recordJson.verified.length === 0, "wasm opened the native account record");
ok(hex(Buffer.from(recordJson.deviceList, "base64")) === hex(bobList), "the native core put its list in the record");
ok(hex(bobLaptop.ownDeviceList) === hex(bobList) && !record.listStale, "wasm anchored the record's list");
assert.throws(
  () => wasm.E2eeDevice.createFromPasskey(memoryStore(), "bob", bobWrap, new Uint8Array(32), bobKey),
  (e) => e.code === "passkey",
);
checks++;

// 7b. Turning a passkey on from a desktop app. A page in one build seals the
// prompt's result with the hand-off secret to the other build's one-time
// key; that build seals its wrap from it, and the first build opens the
// wrap with the passkey. A hand-off without the secret seals nothing.
const secret = new Uint8Array(32).fill(0x33);
const turnOnKey = await native("handoff_key");
const forged = wasm.sealHandoff(unhex(turnOnKey), cred, new Uint8Array(32).fill(1));
await assert.rejects(native("wrap_from_handoff", { sealed: hex(forged), secret: hex(secret), credential: hex(cred) }), (e) => e.code === "passkey");
checks++;
const turnOnKey2 = await native("handoff_key");
const withSecret = wasm.sealHandoffWithSecret(unhex(turnOnKey2), cred, prf, secret);
const bobTurnedOn = unhex(await native("wrap_from_handoff", { sealed: hex(withSecret), secret: hex(secret), credential: hex(cred) }));
const bobPhone = wasm.E2eeDevice.createFromPasskey(memoryStore(), "bob", bobTurnedOn, prf, bobKey);
ok(hex(bobPhone.identityKey) === hex(bobKey), "wasm opened the wrap native sealed from a hand-off");

const turnOn = new wasm.E2eeHandoffKey();
const sealedWithSecret = unhex(await native("seal_handoff", {
  public_key: hex(turnOn.publicKey), credential: hex(cred), prf: hex(prf), secret: hex(secret),
}));
const authenticated = turnOn.openWithSecret(sealedWithSecret, secret, cred);
ok(hex(authenticated.credentialId) === hex(cred) && authenticated.prf === undefined,
  "wasm opened the native hand-off with its secret");
const aliceTurnedOn = alice.sealPasskeyWrapFromHandoff(authenticated);
const aliceTablet = wasm.E2eeDevice.createFromPasskey(memoryStore(), "alice", aliceTurnedOn, prf, alice.identityKey);
ok(hex(aliceTablet.identityKey) === hex(alice.identityKey), "a wasm wrap from a hand-off opens");
const wrongSecret = new wasm.E2eeHandoffKey();
const sealedWrong = unhex(await native("seal_handoff", {
  public_key: hex(wrongSecret.publicKey), credential: hex(cred), prf: hex(prf), secret: hex(new Uint8Array(32).fill(0x34)),
}));
assert.throws(() => wrongSecret.openWithSecret(sealedWrong, secret, cred), (e) => e.code === "passkey");
checks++;
const otherPasskey = new wasm.E2eeHandoffKey();
const sealedOther = wasm.sealHandoffWithSecret(otherPasskey.publicKey, cred, prf, secret);
assert.throws(
  () => otherPasskey.openWithSecret(sealedOther, secret, new TextEncoder().encode("credential-2")),
  (e) => e.code === "passkey",
);
checks++;

// 8. A key package is added only as the device its own certificate names,
// and only when the account's list names that device. Alice approves two
// devices and signs one of them out; the server hands its package over
// anyway. Both builds reach the same decision on the same answer.
function aliceDevice() {
  const d = wasm.E2eeDevice.createDevice(memoryStore(), "alice");
  d.installCertificate(alice.certifyDevice(d.certificateRequest(), now));
  return d;
}
const listedDevice = aliceDevice();
const signedOut = aliceDevice();
alice.signOut(signedOut.deviceId);
publishAlice([alice.certificate, listedDevice.certificate, signedOut.certificate]);
const aliceClaim = (kps) => ({ identityKey: alice.identityKey, deviceList: aliceList, keyPackages: kps });
const relabelled = signedOut.keyPackages(1);
assert.throws(
  () => alice.addDevices(g, [{ account: "alice", answer: aliceClaim(relabelled) }], now),
  (e) => e.code === "not-admitted" && e.admissions[0].held[0].why === "not-listed",
);
checks++;
const own = alice.admit("alice", aliceClaim([]), now);
const gap = own.work.find((w) => w.groupId === g);
ok(own.work.length === 2 && gap.role === "own" && gap.addDue, "wasm finds the gap in both its DMs");
ok(gap.add.length === 1 && gap.add[0] === listedDevice.deviceId, "the gap is the listed device");
const nativeView = await native("admit", {
  account: "alice",
  answer: { identityKey: hex(alice.identityKey), deviceList: hex(aliceList), keyPackages: [hex(relabelled[0])] },
});
ok(nativeView.list === `checked:${own.list.counter}`, "native checks the wasm-signed list alike");
ok(nativeView.devices.length === 2 && nativeView.ready.length === 0, "native holds the signed-out device back too");
const letIn = alice.addDevices(g, [{ account: "alice", answer: aliceClaim(listedDevice.keyPackages(1)) }], now);
ok(letIn.welcome instanceof Uint8Array, "wasm adds the listed device");
ok(letIn.added.length === 1 && letIn.added[0].deviceId === listedDevice.deviceId, "only the listed device");
alice.discardCommit(g);

// 9. A device added with a passkey starts from the list the account record
// carries: before that it takes no list that leaves it out, and after it a
// replayed older list is refused.
const passkeyLaptop = wasm.E2eeDevice.createFromPasskey(memoryStore(), "alice", aliceWrap, prf, alice.identityKey);
const shown = (deviceList) => ({
  identityKey: alice.identityKey, deviceList,
  certificates: [alice.certificate, listedDevice.certificate, passkeyLaptop.certificate],
});
let laptopStep = passkeyLaptop.nextDeviceList(shown(firstAliceList), now);
ok(laptopStep.step === "held" && laptopStep.reason === "unanchored", "an unanchored device signs nothing");
passkeyLaptop.anchorDeviceList(alice.ownDeviceList);
laptopStep = passkeyLaptop.nextDeviceList(shown(firstAliceList), now);
ok(laptopStep.step === "held" && laptopStep.reason === "older", "the anchor refuses a replayed list");
laptopStep = passkeyLaptop.nextDeviceList(shown(aliceList), now);
ok(laptopStep.step === "publish" && laptopStep.counter === own.list.counter + 1, "the laptop adds itself to the newest list");

child.stdin.end();
console.log(`interop: ${checks} checks passed between wasm and native`);

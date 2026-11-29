# Working on the IRCord encryption core

This repository owns the shared end-to-end encryption core: the Rust crate,
the wasm package, and the wire specification ([docs/wire.md](docs/wire.md)).
The web and GPUI clients consume it; the backend stores its outputs as opaque
bytes and never depends on it. Layout and commands are in
[README.md](README.md). The contributor contract shared by the IRCord
repositories (issues, claims, scope, style) is the
[development workspace's AGENTS.md](https://github.com/ircord/dev-environment/blob/main/AGENTS.md);
this file adds only what is particular to this repository.

## Sharp edges

- The wire format is a contract with every client and with stored state.
  A change to a byte layout, a label, the payload JSON or the MLS profile
  updates [docs/wire.md](docs/wire.md) and the vectors under `test-vectors/`
  in the same change. Regenerate deterministic vectors with
  `cargo run -p ircord-e2ee --example generate-vectors --features test-vectors`;
  pass `test-vectors <name>...` to regenerate only some, because `dm.json`
  and `handoff.json` get fresh keys each run. `state-v2.json` and
  `state-v3.json` hold state saved by older cores and are never
  regenerated; a new state format keeps opening them.
- Never add the `wasm32-unknown-unknown` target or wasm-bindgen to a shared
  host toolchain. `tools/wasm.sh` runs in the container from
  `tools/wasm.Dockerfile` when the toolchain is missing. The
  wasm-bindgen-cli version must equal the `wasm-bindgen` version in
  `Cargo.lock` (`tools/wasm.sh bindgen-version`); bump both together.
- OpenMLS is pinned exactly (`=0.9.2`). Its storage values are inside the
  state blob, so an OpenMLS upgrade needs a check that old state still
  opens, and usually a new `dm.json`.
- Every `Device` operation is a transaction: on error it restores the last
  saved state (`Device::transact`). New operations go through it.
- Each peer-supplied leaf passes `Device::check_leaf` (in a group commit
  or Welcome, `check_group_leaf`); a new path that accepts a leaf, a key
  package or a commit must call it.
- Server answers go into the core as they arrived (`AccountAnswer`). No
  public call takes a bare key package, a device list, or a set of devices
  the caller concluded from server data: a parameter that carries such a
  conclusion moves the security check into every client. A new path that
  adds, removes or signs devices goes through admission
  (`device/admission.rs`, [docs/wire.md](docs/wire.md) 7.4.5). Only
  `readmit` takes a key package directly: the rejoin request's signature
  binds it to a device already in the group.
- Name a message's sender from the credential OpenMLS verified it against
  (`ProcessedMessage::credential`), never from the leaf index in the current
  tree: indexes are reused after removals, and past epochs still decrypt.
- Group commits have no central log: every device settles an epoch with
  `Device::apply_candidates`, so whether a commit is accepted must depend
  only on the group state and the commit, never on a device's pins, clock
  or other local state, or the group forks ([docs/wire.md](docs/wire.md)
  7.5). That is why group identity changes are reported rather than
  refused, and why key packages are valid at any time. A new group check
  goes into `check_group_commit`, which also vets the device's own commits.

## Delivery

Changes land by pull request on `ircord/e2ee`. Pass this ladder locally on
the exact commit you push, push the branch once, and open the pull request
as a draft.

1. `cargo fmt --all --check`
2. `cargo clippy --workspace --all-targets --locked -- -D warnings`
3. `cargo test --workspace --locked`: unit tests, the DM state tests, the
   shared vectors, and the parser mutation tests.
4. `tools/wasm.sh`: clippy for wasm32, the wasm tests under Node (shared
   vectors included), the web and Node packages, and the live exchange
   between the wasm build and a native device.
5. After a parser change, the fuzz targets for a few minutes each
   ([fuzz/README.md](fuzz/README.md)).
6. One line under `## Unreleased` in `CHANGELOG.md` for changes a client
   developer or user would notice.

CI is `.github/workflows/check.yaml`: job `native` runs steps 1 to 3 and job
`wasm` runs step 4, on pushes to `main` and on pull requests (`opened`,
`synchronize`, `reopened`, `ready_for_review`). Both jobs skip draft pull
requests, so a draft runs nothing and marking it ready runs CI once.

Review: before the push, the diff gets one review round from a reviewer who
did not write it, and its findings are fixed in that same push. After the
pull request is marked ready, the maintainer reviews it; fixes for that
review land in one push, and nothing is pushed after an approval.

Release: nothing is published yet. Clients pin this repository by commit.
A version tag `vX.Y.Z` is made only when the maintainer asks for a release;
the release commit moves `## Unreleased` into that version's section and
bumps `version` in the workspace `Cargo.toml`.

## Maintaining this file

Keep this file for knowledge useful to almost every future agent session in this project.
Do not repeat what the codebase already shows; point to the authoritative file or command instead.
Prefer rewriting or pruning existing entries over appending new ones.
When updating this file, preserve this bar for all agents and keep entries concise.

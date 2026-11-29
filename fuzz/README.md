# Fuzzing

Ten targets, each calling the matching check in
`crates/core/src/fuzz.rs`:

| Target | Input |
|---|---|
| `envelope` | a `+ircord/e2ee` tag value |
| `payload` | the JSON inside an MLS application message |
| `certificate` | a device certificate or certificate request |
| `device` | bytes given to a device in a DM as a tag value, a commit and a Welcome |
| `group` | a signed device list, group settings or a rejoin request |
| `handshake` | a handshake line's tag value, or any handshake object |
| `group_device` | bytes given to a device in a group as a candidate commit, a Welcome, a rejoin request and a device list |
| `admission` | bytes given to admission as an account's device list, a key package, its identity key and a directory certificate |
| `file` | a downloaded encrypted file, a file key and a group id as text |
| `passkey` | a passkey wrap, an account record, a passkey hand-off or an identity handover |

They need nightly Rust and [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz):

```sh
cargo +nightly fuzz run envelope -- -max_total_time=300
```

`crates/core/tests/parsers.rs` runs the same checks on stable over mutated
test vectors, so every CI run exercises them; the fuzzers run longer, by hand.

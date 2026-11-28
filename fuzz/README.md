# Fuzzing

Four targets, one per parser, each calling the matching check in
`crates/core/src/fuzz.rs`:

| Target | Input |
|---|---|
| `envelope` | a `+ircord/e2ee` tag value |
| `payload` | the JSON inside an MLS application message |
| `certificate` | a device certificate or certificate request |
| `device` | bytes given to a device in a DM as a tag value, a commit and a Welcome |

They need nightly Rust and [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz):

```sh
cargo +nightly fuzz run envelope -- -max_total_time=300
```

`crates/core/tests/parsers.rs` runs the same checks on stable over mutated
test vectors, so every CI run exercises them; the fuzzers run longer, by hand.

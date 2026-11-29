//! The shared test vectors, natively. `crates/wasm/tests/vectors.rs` runs the
//! same files in the wasm build.

use ircord_e2ee::test_vectors::{FILES, run};

macro_rules! vectors {
    ($($name:literal),* $(,)?) => {
        &[$(($name, include_str!(concat!("../../../test-vectors/", $name, ".json")))),*]
    };
}

const ALL: &[(&str, &str)] = vectors![
    "certificates",
    "envelopes",
    "payloads",
    "split",
    "security-codes",
    "groups",
    "handshake",
    "group-ids",
    "files",
    "dm",
    "passkey",
    "handoff",
    "state-v2",
    "state-v3",
    "admission"
];

#[test]
fn every_vector_file_passes() {
    assert_eq!(ALL.len(), FILES.len());
    for (name, json) in ALL {
        let n = run(name, json).unwrap();
        println!("{name}: {n} cases");
    }
}

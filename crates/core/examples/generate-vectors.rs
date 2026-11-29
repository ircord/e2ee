//! Regenerates the files under `test-vectors/`.
//!
//! `cargo run -p ircord-e2ee --example generate-vectors --features test-vectors`
//!
//! Deterministic files come out identical; `dm.json` and `handoff.json` get
//! fresh keys each run, so regenerate them only when their format changes.
//! `state-v2.json` and `state-v3.json` were saved by the version 2 and 3
//! cores and are never written.

use std::path::PathBuf;

fn main() {
    let dir = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors"));
    let only: Vec<String> = std::env::args().skip(2).collect();
    for (name, contents) in ircord_e2ee::test_vectors::generate() {
        if !only.is_empty() && !only.iter().any(|o| o == name) {
            continue;
        }
        let path = dir.join(format!("{name}.json"));
        std::fs::write(&path, contents).expect("write vector file");
        println!("wrote {}", path.display());
    }
}

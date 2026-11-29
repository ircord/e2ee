//! The fuzz targets' checks on stable Rust: every parser gets the valid
//! vectors, systematic mutations of them, and pseudo-random bytes.
//! `fuzz/` runs the same checks under libFuzzer for longer.

use ircord_e2ee::fuzz;

/// A small deterministic generator, so failures reproduce.
struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn bytes(&mut self, max: usize) -> Vec<u8> {
        let n = (self.next() as usize) % (max + 1);
        (0..n).map(|_| self.next() as u8).collect()
    }
}

/// Bit flips, truncations, insertions and deletions of `seed`.
fn mutations(seed: &[u8], rng: &mut XorShift, count: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for i in 0..seed.len().min(64) {
        let mut m = seed.to_vec();
        m[i] ^= 1 << (i % 8);
        out.push(m);
        out.push(seed[..i].to_vec());
    }
    for _ in 0..count {
        let mut m = seed.to_vec();
        for _ in 0..(1 + rng.next() % 4) {
            if m.is_empty() {
                m.push(rng.next() as u8);
                continue;
            }
            let at = (rng.next() as usize) % m.len();
            match rng.next() % 4 {
                0 => m[at] ^= rng.next() as u8,
                1 => m.insert(at, rng.next() as u8),
                2 => {
                    m.remove(at);
                }
                _ => m.truncate(at),
            }
        }
        out.push(m);
    }
    out
}

fn vector_strings(file: &str, key: &str) -> Vec<Vec<u8>> {
    let v: serde_json::Value = serde_json::from_str(file).unwrap();
    v[key]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| match c {
            serde_json::Value::String(s) => s.clone().into_bytes(),
            other => other["value"]
                .as_str()
                .or(other["json"].as_str())
                .unwrap()
                .as_bytes()
                .to_vec(),
        })
        .collect()
}

#[test]
fn envelope_parser() {
    let mut rng = XorShift(1);
    let file = include_str!("../../../test-vectors/envelopes.json");
    let mut inputs = vector_strings(file, "valid");
    inputs.extend(vector_strings(file, "invalid"));
    inputs.push(fuzz::seeds().0.into_bytes());
    for seed in inputs.clone() {
        for m in mutations(&seed, &mut rng, 200) {
            fuzz::envelope(&m);
        }
    }
    for _ in 0..5000 {
        fuzz::envelope(&rng.bytes(64));
    }
}

#[test]
fn payload_parser() {
    let mut rng = XorShift(2);
    let file = include_str!("../../../test-vectors/payloads.json");
    let mut inputs = vector_strings(file, "valid");
    inputs.extend(vector_strings(file, "invalid"));
    for seed in inputs {
        for m in mutations(&seed, &mut rng, 200) {
            fuzz::payload(&m);
        }
    }
    for _ in 0..5000 {
        fuzz::payload(&rng.bytes(128));
    }
}

#[test]
fn certificate_parser() {
    let mut rng = XorShift(3);
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../../test-vectors/certificates.json")).unwrap();
    for case in v["valid"].as_array().unwrap() {
        for key in ["certificate", "request"] {
            let hex = case[key].as_str().unwrap();
            let seed: Vec<u8> = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect();
            fuzz::certificate(&seed);
            for m in mutations(&seed, &mut rng, 300) {
                fuzz::certificate(&m);
            }
        }
    }
    for _ in 0..5000 {
        fuzz::certificate(&rng.bytes(200));
    }
}

#[test]
fn device_inputs() {
    let mut rng = XorShift(4);
    let (tag, commit) = fuzz::seeds();
    for m in mutations(tag.as_bytes(), &mut rng, 100) {
        fuzz::device(&m);
    }
    for m in mutations(&commit, &mut rng, 100) {
        fuzz::device(&m);
    }
    for _ in 0..200 {
        fuzz::device(&rng.bytes(300));
    }
}

fn hex_field(case: &serde_json::Value, key: &str) -> Vec<u8> {
    let hex = case[key].as_str().unwrap();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn group_parsers() {
    let mut rng = XorShift(5);
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../../test-vectors/groups.json")).unwrap();
    for key in [
        "device_lists",
        "invalid_device_lists",
        "settings",
        "invalid_settings",
        "rejoin_requests",
        "invalid_rejoin_requests",
    ] {
        for case in v[key].as_array().unwrap() {
            let seed = hex_field(case, "bytes");
            fuzz::group(&seed);
            for m in mutations(&seed, &mut rng, 200) {
                fuzz::group(&m);
            }
        }
    }
    for _ in 0..5000 {
        fuzz::group(&rng.bytes(200));
    }
}

#[test]
fn handshake_parsers() {
    let mut rng = XorShift(6);
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../../test-vectors/handshake.json")).unwrap();
    for case in v["objects"].as_array().unwrap() {
        let seed = hex_field(case, "bytes");
        fuzz::handshake(&seed);
        for m in mutations(&seed, &mut rng, 100) {
            fuzz::handshake(&m);
        }
        for line in case["lines"].as_array().unwrap() {
            let line = line.as_str().unwrap().as_bytes();
            fuzz::handshake(line);
            for m in mutations(line, &mut rng, 20) {
                fuzz::handshake(&m);
            }
        }
    }
    for line in v["invalid_lines"].as_array().unwrap() {
        fuzz::handshake(line.as_str().unwrap().as_bytes());
    }
    for _ in 0..5000 {
        fuzz::handshake(&rng.bytes(120));
    }
}

#[test]
fn group_device_inputs() {
    let mut rng = XorShift(7);
    let (commit, rejoin) = fuzz::group_seeds();
    for m in mutations(&commit, &mut rng, 60) {
        fuzz::group_device(&m);
    }
    for m in mutations(&rejoin, &mut rng, 60) {
        fuzz::group_device(&m);
    }
    for _ in 0..100 {
        fuzz::group_device(&rng.bytes(300));
    }
}

#[test]
fn file_and_group_id_parsers() {
    let mut rng = XorShift(8);
    let seed = fuzz::file_seed();
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../../test-vectors/group-ids.json")).unwrap();
    let mut seeds = vec![seed.bytes.clone(), seed.key.into_bytes()];
    seeds.extend(vector_strings(&v.to_string(), "valid"));
    for s in &seeds {
        fuzz::file(s);
        for m in mutations(s, &mut rng, 300) {
            fuzz::file(&m);
        }
    }
    for _ in 0..5000 {
        fuzz::file(&rng.bytes(64));
    }
}

#[test]
fn passkey_parsers() {
    let mut rng = XorShift(9);
    let mut seeds = fuzz::passkey_seeds().to_vec();
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../../test-vectors/passkey.json")).unwrap();
    for (group, key) in [("wraps", "wrap"), ("records", "record")] {
        for kind in ["valid", "invalid"] {
            for case in v[group][kind].as_array().unwrap() {
                seeds.push(hex_field(case, key));
            }
        }
    }
    let h: serde_json::Value =
        serde_json::from_str(include_str!("../../../test-vectors/handoff.json")).unwrap();
    for kind in ["valid", "invalid"] {
        for case in h[kind].as_array().unwrap() {
            seeds.push(hex_field(case, "sealed"));
        }
        for case in h["authenticated"][kind].as_array().unwrap() {
            seeds.push(hex_field(case, "sealed"));
        }
        for case in h["identity"][kind].as_array().unwrap() {
            seeds.push(hex_field(case, "sealed"));
        }
    }
    for s in &seeds {
        fuzz::passkey(s);
        for m in mutations(s, &mut rng, 150) {
            fuzz::passkey(&m);
        }
    }
    for _ in 0..5000 {
        fuzz::passkey(&rng.bytes(200));
    }
}

#[test]
fn admission_inputs() {
    let mut rng = XorShift(9);
    let (list, key_package) = fuzz::admission_seeds();
    for seed in [&list, &key_package] {
        fuzz::admission(seed);
        for m in mutations(seed, &mut rng, 40) {
            fuzz::admission(&m);
        }
    }
    for _ in 0..50 {
        fuzz::admission(&rng.bytes(200));
    }
}

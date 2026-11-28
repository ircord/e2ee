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

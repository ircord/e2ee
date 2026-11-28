//! The checks the fuzz targets in `fuzz/` run, one per parser. Each takes
//! arbitrary bytes, must never panic, and asserts that anything accepted
//! re-encodes to what was parsed. `tests/parsers.rs` runs the same checks
//! over mutated inputs on stable Rust, so CI exercises them on every change.

use std::sync::OnceLock;

use crate::{
    CertificateRequest, Device, DeviceCertificate, Envelope, MemoryStorage, Payload, Received,
};

/// `Envelope::parse` on arbitrary text.
pub fn envelope(data: &[u8]) {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    if let Ok(env) = Envelope::parse(text) {
        assert_eq!(env.encode(), text, "an accepted envelope is canonical");
    }
}

/// `Payload::from_bytes` on arbitrary bytes.
pub fn payload(data: &[u8]) {
    if let Ok(p) = Payload::from_bytes(data) {
        let again = Payload::from_json(&p.to_bytes()).expect("re-encoded payload parses");
        assert_eq!(again, p, "payload round trip");
        let _ = p.split(512);
    }
}

/// Certificates and certificate requests on arbitrary bytes.
pub fn certificate(data: &[u8]) {
    if let Ok(cert) = DeviceCertificate::from_bytes(data) {
        assert_eq!(cert.to_bytes(), data, "certificate round trip");
    }
    if let Ok(req) = CertificateRequest::from_bytes(data) {
        assert_eq!(req.to_bytes(), data, "request round trip");
    }
}

struct Fixture {
    /// Bob's state after joining a DM with Alice.
    bob: Vec<u8>,
    /// One valid tag from Alice, as a seed.
    pub tag: String,
    /// One valid commit from Alice.
    pub commit: Vec<u8>,
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let mut alice = Device::create_account(MemoryStorage::new(), "alice").expect("alice");
        let mut bob = Device::create_account(MemoryStorage::new(), "bob").expect("bob");
        let kps = bob.key_packages(1).expect("key package");
        let started = alice.start_dm("bob", &kps).expect("start");
        bob.join_dm(&started.welcome).expect("join");
        let tag = alice
            .encrypt(&started.group_id, &Payload::text("seed").expect("payload"))
            .expect("encrypt")
            .remove(0);
        let commit = alice.self_update(&started.group_id).expect("update").commit;
        Fixture {
            bob: bob.export_state().to_vec(),
            tag,
            commit,
        }
    })
}

/// A valid tag value and a valid commit, for seeding mutations.
pub fn seeds() -> (String, Vec<u8>) {
    let f = fixture();
    (f.tag.clone(), f.commit.clone())
}

/// Feeds arbitrary bytes to a device in a DM: as a tag value, as a commit
/// from the group log, and as a Welcome. Nothing may panic, and a failed
/// call must leave the device able to read the real message afterwards.
pub fn device(data: &[u8]) {
    let f = fixture();
    let mut bob = Device::open(MemoryStorage::with_state(f.bob.clone())).expect("open");
    let accepted = match core::str::from_utf8(data) {
        Ok(tag) => bob.receive(tag, "alice").is_ok(),
        Err(_) => false,
    };
    let _ = bob.process_commit(data);
    let _ = bob.join_dm(data);
    if !accepted {
        assert!(
            matches!(bob.receive(&f.tag, "alice"), Ok(Received::Message { .. })),
            "a rejected input changed the device"
        );
    }
}

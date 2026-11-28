//! The checks the fuzz targets in `fuzz/` run, one per parser. Each takes
//! arbitrary bytes, must never panic, and asserts that anything accepted
//! re-encodes to what was parsed. `tests/parsers.rs` runs the same checks
//! over mutated inputs on stable Rust, so CI exercises them on every change.

use std::sync::OnceLock;

use crate::{
    CertificateRequest, Device, DeviceCertificate, Envelope, GroupIdBytes, MemoryStorage, Payload,
    Received, SealedFile, open_file,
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

/// One encrypted file from fixed key and nonce, as a seed.
pub fn file_seed() -> SealedFile {
    crate::file::seal_with(&[7; 32], &[9; 12], b"seed file").expect("small file")
}

/// `open_file` on an arbitrary downloaded file and arbitrary key text, and
/// `GroupIdBytes::from_hex` on the same text. A file opens only when it is
/// the sealed one, under its own key; an accepted group id is canonical.
pub fn file(data: &[u8]) {
    let seed = file_seed();
    let rehashed = crate::codec::hex(&<sha2::Sha256 as sha2::Digest>::digest(data));
    for sha256 in [&seed.sha256, &rehashed] {
        if let Ok(plain) = open_file(data, &seed.key, sha256) {
            assert_eq!(data, seed.bytes, "only the sealed file opens");
            assert_eq!(plain, b"seed file");
        }
    }
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    if open_file(&seed.bytes, text, &seed.sha256).is_ok() {
        assert_eq!(text, seed.key, "only the file's own key text opens it");
    }
    if let Ok(id) = GroupIdBytes::from_hex(text) {
        assert_eq!(id.to_hex(), text, "an accepted group id is canonical");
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

/// Device lists, group settings and rejoin requests on arbitrary bytes.
pub fn group(data: &[u8]) {
    if let Ok(list) = crate::DeviceList::from_bytes(data) {
        assert_eq!(list.to_bytes(), data, "device list round trip");
    }
    if let Ok(settings) = crate::GroupSettings::from_bytes(data) {
        assert_eq!(settings.to_bytes(), data, "settings round trip");
    }
    if let Ok(request) = crate::RejoinRequest::from_bytes(data) {
        assert_eq!(request.to_bytes(), data, "rejoin request round trip");
    }
}

/// Handshake lines and objects on arbitrary bytes.
pub fn handshake(data: &[u8]) {
    use crate::handshake::{Line, Object, ObjectKind};
    if let Ok(text) = core::str::from_utf8(data)
        && let Ok(line) = Line::parse(text)
    {
        assert_eq!(line.encode(), text, "an accepted line is canonical");
    }
    for kind in [
        ObjectKind::DirectoryRequest,
        ObjectKind::DirectoryReply,
        ObjectKind::Commit,
        ObjectKind::Welcome,
        ObjectKind::WelcomeReceipt,
        ObjectKind::LogRequest,
        ObjectKind::RejoinRequest,
        ObjectKind::Notice,
    ] {
        if let Ok(object) = Object::parse(kind, data) {
            let again = object.to_bytes().expect("an accepted object encodes");
            assert_eq!(again, data, "{kind:?} round trip");
        }
    }
}

struct GroupFixture {
    /// Bob's state in a group with Alice (creator) and Carol.
    bob: Vec<u8>,
    group: crate::GroupIdBytes,
    tag: String,
    commit: Vec<u8>,
    rejoin: Vec<u8>,
}

fn group_fixture() -> &'static GroupFixture {
    static FIXTURE: OnceLock<GroupFixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let mut alice = Device::create_account(MemoryStorage::new(), "alice").expect("alice");
        let mut bob = Device::create_account(MemoryStorage::new(), "bob").expect("bob");
        let mut carol = Device::create_account(MemoryStorage::new(), "carol").expect("carol");
        let kps = [
            bob.key_packages(1).expect("kp").remove(0),
            carol.key_packages(1).expect("kp").remove(0),
        ];
        let created = alice.create_group("fuzz", &kps).expect("group");
        bob.join_group(&created.welcome).expect("join");
        carol.join_group(&created.welcome).expect("join");
        let g = created.group_id;
        let tag = alice
            .encrypt(&g, &Payload::text("seed").expect("payload"))
            .expect("encrypt")
            .remove(0);
        let commit = carol.self_update(&g).expect("update").commit;
        carol.discard_commit(&g).expect("discard");
        let rejoin = carol.rejoin_request(&g).expect("rejoin");
        GroupFixture {
            bob: bob.export_state().to_vec(),
            group: g,
            tag,
            commit,
            rejoin,
        }
    })
}

/// A valid group commit and rejoin request, for seeding mutations.
pub fn group_seeds() -> (Vec<u8>, Vec<u8>) {
    let f = group_fixture();
    (f.commit.clone(), f.rejoin.clone())
}

/// Feeds arbitrary bytes to a device in a group: as a candidate commit, a
/// Welcome, a rejoin request and a device list. Nothing may panic, and a
/// failed call must leave the device able to read the real message.
pub fn group_device(data: &[u8]) {
    let f = group_fixture();
    let mut bob = Device::open(MemoryStorage::with_state(f.bob.clone())).expect("open");
    let moved = matches!(
        bob.apply_candidates(&f.group, &[data.to_vec()]),
        Ok(crate::Resolution {
            accepted: Some(_),
            ..
        })
    );
    let _ = bob.join_group(data);
    let _ = bob.readmit(&f.group, data, "carol");
    let _ = bob.check_device_list(data);
    if !moved {
        assert!(
            matches!(bob.receive(&f.tag, "alice"), Ok(Received::Message { .. })),
            "a rejected input changed the device"
        );
    }
}

//! The checks the fuzz targets in `fuzz/` run, one per parser. Each takes
//! arbitrary bytes, must never panic, and asserts that anything accepted
//! re-encodes to what was parsed. `tests/parsers.rs` runs the same checks
//! over mutated inputs on stable Rust, so CI exercises them on every change.

use std::sync::OnceLock;

use crate::testing::{Directory, NOW};
use crate::{
    AccountAnswer, CertificateRequest, Device, DeviceCertificate, Envelope, GroupIdBytes,
    ListState, ListStep, MemoryStorage, Payload, Received, SealedFile, open_file,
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
        let mut dir = Directory::new();
        dir.register(&bob);
        dir.publish(&mut bob, NOW);
        let kps = bob.key_packages(1).expect("key package");
        let started = alice
            .start_dm("bob", &dir.claim("bob", kps), &None, NOW)
            .expect("start");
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
        let mut dir = Directory::new();
        for d in [&mut bob, &mut carol] {
            dir.register(d);
            dir.publish(d, NOW);
        }
        let people = [
            (
                "bob".to_string(),
                dir.claim("bob", bob.key_packages(1).expect("kp")),
            ),
            (
                "carol".to_string(),
                dir.claim("carol", carol.key_packages(1).expect("kp")),
            ),
        ];
        let created = alice
            .create_group("fuzz", &people, &None, NOW)
            .expect("group");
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
/// Welcome, a rejoin request and a member's device list. Nothing may panic,
/// and a failed call must leave the device able to read the real message.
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
    let list = AccountAnswer {
        device_list: Some(data.to_vec()),
        ..AccountAnswer::default()
    };
    let _ = bob.admit("carol", &Some(list), NOW);
    if !moved {
        assert!(
            matches!(bob.receive(&f.tag, "alice"), Ok(Received::Message { .. })),
            "a rejected input changed the device"
        );
    }
}

const SEED_PRF: [u8; 32] = [0x42; 32];

struct PasskeyFixture {
    identity: crate::AccountIdentity,
    wrap: Vec<u8>,
    record: Vec<u8>,
    handoff: Vec<u8>,
    authenticated: Vec<u8>,
    device: crate::DeviceKey,
    handover: Vec<u8>,
}

const HANDOFF_SEED: [u8; 32] = [5; 32];
const HANDOFF_SECRET: [u8; 32] = [7; 32];

fn passkey_fixture() -> &'static PasskeyFixture {
    static FIXTURE: OnceLock<PasskeyFixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        // Keys of their own, so that no vector opens under them.
        let identity = crate::AccountIdentity::from_seed(&[0x33; 32]);
        let wrap = crate::passkey::PasskeyWrap::seal_raw(
            "alice",
            identity.public_key(),
            &identity.seed(),
            b"credential",
            &SEED_PRF,
            [2; 32],
            [3; 12],
        )
        .expect("valid")
        .to_bytes();
        let record = crate::passkey::AccountRecord::seal_with(
            &identity,
            "alice",
            7,
            r#"{"verified":[]}"#,
            [4; 12],
        )
        .expect("valid")
        .to_bytes();
        let handoff_key = crate::HandoffKey::from_seed(&HANDOFF_SEED).expect("key");
        let handoff =
            crate::seal_handoff(&handoff_key.public_key(), b"credential", &SEED_PRF).expect("seal");
        let authenticated = crate::seal_handoff_with_secret(
            &handoff_key.public_key(),
            b"credential",
            &SEED_PRF,
            &HANDOFF_SECRET,
        )
        .expect("seal");
        let device = crate::DeviceKey::from_seed(&[6; 32]);
        let handover =
            crate::passkey::seal_identity(&identity, &device.public_key()).expect("seal");
        PasskeyFixture {
            identity,
            wrap,
            record,
            handoff,
            authenticated,
            device,
            handover,
        }
    })
}

/// A passkey wrap, an account record, passkey hand-offs without and with a
/// secret, and an identity handover, as seeds.
pub fn passkey_seeds() -> [Vec<u8>; 5] {
    let f = passkey_fixture();
    [
        f.wrap.clone(),
        f.record.clone(),
        f.handoff.clone(),
        f.authenticated.clone(),
        f.handover.clone(),
    ]
}

/// Passkey wraps, account records, passkey hand-offs and identity handovers
/// on arbitrary bytes. Anything accepted re-encodes to what was parsed, and
/// only the seeds open under the seeds' keys.
pub fn passkey(data: &[u8]) {
    let f = passkey_fixture();
    if let Ok(wrap) = crate::PasskeyWrap::from_bytes(data) {
        assert_eq!(wrap.to_bytes(), data, "wrap round trip");
        if let Ok(identity) = wrap.open(&SEED_PRF) {
            assert_eq!(data, f.wrap, "only the sealed wrap opens");
            assert_eq!(identity.public_key(), f.identity.public_key());
        }
    }
    if let Ok(record) = crate::AccountRecord::from_bytes(data) {
        assert_eq!(record.to_bytes(), data, "record round trip");
        if let Ok((counter, _)) = crate::passkey::open_record(&f.identity, "alice", 0, data) {
            assert_eq!(data, f.record, "only the sealed record opens");
            assert_eq!(counter, 7);
        }
    }
    let key = || crate::HandoffKey::from_seed(&HANDOFF_SEED).expect("key");
    if let Ok(unlock) = key().open(data) {
        assert!(
            data == f.handoff || data == f.authenticated,
            "only the sealed hand-offs open"
        );
        assert_eq!(unlock.credential_id, b"credential");
    }
    if let Ok(unlock) = key().open_with_secret(data, &HANDOFF_SECRET, b"credential") {
        assert_eq!(
            data, f.authenticated,
            "only the hand-off with the secret opens"
        );
        assert_eq!(unlock.credential_id, b"credential");
    }
    if let Ok(identity) = crate::passkey::open_identity(&f.device, &f.identity.public_key(), data) {
        assert_eq!(data, f.handover, "only the sealed handover opens");
        assert_eq!(identity.public_key(), f.identity.public_key());
    }
}

struct AdmissionFixture {
    /// Alice's state after checking Bob's list.
    alice: Vec<u8>,
    /// Bob's state after checking his own list.
    bob: Vec<u8>,
    /// What Bob's directory answers.
    answer: AccountAnswer,
    /// One key package of a device Bob's list names.
    key_package: Vec<u8>,
}

fn admission_fixture() -> &'static AdmissionFixture {
    static FIXTURE: OnceLock<AdmissionFixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let mut alice = Device::create_account(MemoryStorage::new(), "alice").expect("alice");
        let mut bob = Device::create_account(MemoryStorage::new(), "bob").expect("bob");
        let mut laptop = Device::create_device(MemoryStorage::new(), "bob").expect("laptop");
        let request = laptop.certificate_request().expect("request").to_bytes();
        let cert = bob.certify_device(&request, NOW).expect("certify");
        laptop
            .install_certificate(&cert.to_bytes())
            .expect("install");
        let mut dir = Directory::new();
        dir.register(&bob);
        dir.register(&laptop);
        dir.publish(&mut bob, NOW);
        let answer = dir.entry("bob").expect("bob's entry");
        alice
            .admit("bob", &Some(answer.clone()), NOW)
            .expect("admit");
        AdmissionFixture {
            alice: alice.export_state().to_vec(),
            bob: bob.export_state().to_vec(),
            answer,
            key_package: laptop.key_packages(1).expect("kp").remove(0),
        }
    })
}

/// Bob's device list and a key package of his listed laptop, as seeds.
pub fn admission_seeds() -> (Vec<u8>, Vec<u8>) {
    let f = admission_fixture();
    (
        f.answer.device_list.clone().expect("a list"),
        f.key_package.clone(),
    )
}

/// Feeds arbitrary bytes to admission as each part of a server's answer:
/// Bob's device list, a key package, his identity key and a certificate in
/// his directory. Nothing may panic; nothing but a listed device's package
/// is ever ready; and no bytes replace the list Alice checked, or get into
/// the list Bob signs.
pub fn admission(data: &[u8]) {
    let f = admission_fixture();
    let mut alice = Device::open(MemoryStorage::with_state(f.alice.clone())).expect("open");
    let seen = alice
        .trust()
        .device_list("bob")
        .expect("bob's list")
        .clone();
    let real = f.answer.clone();
    let answers = [
        AccountAnswer {
            device_list: Some(data.to_vec()),
            key_packages: vec![f.key_package.clone()],
            ..real.clone()
        },
        AccountAnswer {
            key_packages: vec![data.to_vec(), f.key_package.clone()],
            ..real.clone()
        },
        AccountAnswer {
            identity_key: Some(data.to_vec()),
            key_packages: vec![f.key_package.clone()],
            ..real.clone()
        },
    ];
    for answer in answers {
        let Ok(admission) = alice.admit("bob", &Some(answer), NOW) else {
            continue;
        };
        for id in &admission.ready {
            assert!(admission.devices.contains(id), "a ready device is listed");
        }
        if !matches!(admission.list, ListState::Checked { .. }) {
            assert!(
                admission.ready.is_empty(),
                "nothing is ready without a list"
            );
        }
        assert_eq!(
            alice.trust().device_list("bob"),
            Some(&seen),
            "no bytes replace the checked list"
        );
    }
    let mut bob = Device::open(MemoryStorage::with_state(f.bob.clone())).expect("open");
    let mut own = real;
    own.certificates.push(data.to_vec());
    assert_eq!(
        bob.next_device_list(&Some(own), NOW),
        Ok(ListStep::Current),
        "a certificate the identity key did not sign joins no list"
    );
}

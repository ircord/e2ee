//! The shared test vectors and the direct message scenarios, run in the
//! wasm build under Node: `tools/wasm.sh test`.
#![cfg(target_arch = "wasm32")]

use ircord_e2ee::test_vectors::{FILES, run};
use ircord_e2ee::testing::{Directory, NOW};
use ircord_e2ee::{Body, Device, MemoryStorage, Payload, Received};
use wasm_bindgen_test::wasm_bindgen_test;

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

#[wasm_bindgen_test]
fn every_vector_file_passes() {
    assert_eq!(ALL.len(), FILES.len());
    for (name, json) in ALL {
        run(name, json).unwrap();
    }
}

fn text(r: Received) -> String {
    match r {
        Received::Message {
            payload:
                Payload {
                    body: Body::Message { text, .. },
                    ..
                },
            ..
        } => text,
        other => panic!("{other:?}"),
    }
}

#[wasm_bindgen_test]
fn dm_round_trip_with_a_key_update_inside_wasm() {
    let mut alice = Device::create_account(MemoryStorage::new(), "alice").unwrap();
    let mut bob = Device::create_account(MemoryStorage::new(), "bob").unwrap();
    let mut dir = Directory::new();
    dir.register(&bob);
    dir.publish(&mut bob, NOW);
    let kps = bob.key_packages(1).unwrap();
    let started = alice
        .start_dm("bob", &dir.claim("bob", kps), &None, NOW)
        .unwrap();
    let g = started.group_id;
    bob.join_dm(&started.welcome).unwrap();
    let tags = alice.encrypt(&g, &Payload::text("hi").unwrap()).unwrap();
    assert_eq!(text(bob.receive(&tags[0], "alice").unwrap()), "hi");
    let c = bob.self_update(&g).unwrap();
    bob.confirm_commit(&g).unwrap();
    alice.process_commit(&c.commit).unwrap();
    let long = "wasm ".repeat(1500);
    let tags = bob
        .encrypt(&g, &Payload::text(long.clone()).unwrap())
        .unwrap();
    assert!(tags.len() > 1);
    let mut last = None;
    for t in &tags {
        last = Some(alice.receive(t, "bob").unwrap());
    }
    assert_eq!(text(last.unwrap()), long);
    assert_eq!(
        alice.security_code("bob").unwrap(),
        bob.security_code("alice").unwrap()
    );
}

#[wasm_bindgen_test]
fn group_candidates_settle_alike_inside_wasm() {
    let mut alice = Device::create_account(MemoryStorage::new(), "alice").unwrap();
    let mut bob = Device::create_account(MemoryStorage::new(), "bob").unwrap();
    let mut carol = Device::create_account(MemoryStorage::new(), "carol").unwrap();
    let mut dir = Directory::new();
    for d in [&mut bob, &mut carol] {
        dir.register(d);
        dir.publish(d, NOW);
    }
    let people = [
        (
            "bob".to_string(),
            dir.claim("bob", bob.key_packages(1).unwrap()),
        ),
        (
            "carol".to_string(),
            dir.claim("carol", carol.key_packages(1).unwrap()),
        ),
    ];
    let created = alice.create_group("wasm", &people, &None, NOW).unwrap();
    let g = created.group_id;
    bob.join_group(&created.welcome).unwrap();
    carol.join_group(&created.welcome).unwrap();
    let b = bob.self_update(&g).unwrap();
    let c = carol.self_update(&g).unwrap();
    let candidates = [c.commit, b.commit];
    for d in [&mut alice, &mut bob, &mut carol] {
        let r = d.apply_candidates(&g, &candidates).unwrap();
        assert_eq!(r.accepted.map(|(i, _)| i), Some(0));
    }
    let auth = alice.epoch_authenticator(&g).unwrap();
    assert_eq!(bob.epoch_authenticator(&g).unwrap(), auth);
    assert_eq!(carol.epoch_authenticator(&g).unwrap(), auth);
    let tags = carol.encrypt(&g, &Payload::text("won").unwrap()).unwrap();
    assert_eq!(text(alice.receive(&tags[0], "carol").unwrap()), "won");
    assert_eq!(text(bob.receive(&tags[0], "carol").unwrap()), "won");
}

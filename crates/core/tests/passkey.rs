//! The identity key on more than one device: a device added with a
//! passkey, the identity key handed over with a code approval, the account
//! record, and letting the new device into existing conversations.

use ircord_e2ee::testing::{Directory, NOW};
use ircord_e2ee::*;

type Dev = Device<MemoryStorage>;

const PRF: [u8; 32] = [0x5a; 32];
const CREDENTIAL: &[u8] = b"credential-1";

fn account(name: &str) -> Dev {
    Device::create_account(MemoryStorage::new(), name).unwrap()
}

/// A new account's first device, published to `dir` with its first list.
fn published(dir: &mut Directory, name: &str) -> Dev {
    let mut d = account(name);
    dir.register(&d);
    dir.publish(&mut d, NOW);
    d
}

fn kp(d: &mut Dev) -> Vec<u8> {
    d.key_packages(1).unwrap().remove(0)
}

fn text(p: &Received) -> &str {
    match p {
        Received::Message {
            payload:
                Payload {
                    body: Body::Message { text, .. },
                    ..
                },
            ..
        } => text,
        other => panic!("expected a text message, got {other:?}"),
    }
}

/// A device added with the passkey `first` turned on. It starts from the
/// list `first` checked, as the account record carries it.
fn from_passkey(first: &Dev) -> Dev {
    let wrap = first.seal_passkey_wrap(CREDENTIAL, &PRF).unwrap();
    let mut d = Device::create_from_passkey(
        MemoryStorage::new(),
        first.account(),
        &wrap,
        &PRF,
        first.identity_key().unwrap(),
    )
    .unwrap();
    if let Some(list) = first.own_device_list() {
        d.anchor_device_list(list).unwrap();
    }
    d
}

fn passkey_error<T>(r: Result<T>) -> Error {
    match r {
        Ok(_) => panic!("must be refused"),
        Err(e) => e,
    }
}

#[test]
fn a_device_added_with_a_passkey_holds_the_identity_and_certifies_itself() {
    let alice = account("alice");
    let laptop = from_passkey(&alice);
    assert!(laptop.holds_identity());
    assert_eq!(laptop.identity_key(), alice.identity_key());
    assert_ne!(laptop.device_id(), alice.device_id());
    let cert = laptop.certificate().unwrap();
    assert_eq!(cert.account, "alice");
    assert_eq!(cert.device_key, laptop.device_key());
    DeviceCertificate::from_bytes(&cert.to_bytes()).unwrap();
    assert_eq!(
        laptop.trust().get("alice").unwrap().identity_key,
        alice.identity_key().unwrap()
    );

    // It can certify a further device, as the first one can.
    let mut laptop = laptop;
    let mut phone = Device::create_device(MemoryStorage::new(), "alice").unwrap();
    let cert = laptop
        .certify_device(&phone.certificate_request().unwrap().to_bytes(), NOW)
        .unwrap();
    phone.install_certificate(&cert.to_bytes()).unwrap();

    // The saved state opens with the identity key.
    let reopened = Device::open(MemoryStorage::with_state(laptop.export_state().to_vec())).unwrap();
    assert!(reopened.holds_identity());
    assert_eq!(reopened.certificate(), laptop.certificate());
}

#[test]
fn a_passkey_device_signs_the_next_device_list() {
    let mut dir = Directory::new();
    let mut alice = published(&mut dir, "alice");
    let mut laptop = from_passkey(&alice);
    // Until the server shows it, the laptop has nothing to sign.
    assert_eq!(
        laptop.next_device_list(&dir.entry("alice"), NOW).unwrap(),
        ListStep::NotYet
    );
    dir.register(&laptop);
    // No list named it yet: it adds itself to the newest one.
    let ListStep::Publish { list, counter } = dir.publish(&mut laptop, NOW) else {
        panic!("the laptop signs a list")
    };
    assert_eq!(counter, 2);
    let mut ids = vec![alice.device_id(), laptop.device_id()];
    ids.sort();
    assert_eq!(DeviceList::from_bytes(&list).unwrap().devices, ids);
    assert_eq!(
        alice.next_device_list(&dir.entry("alice"), NOW).unwrap(),
        ListStep::Current
    );
}

#[test]
fn a_wrap_that_does_not_fit_installs_nothing() {
    let alice = account("alice");
    let wrap = alice.seal_passkey_wrap(CREDENTIAL, &PRF).unwrap();
    let key = alice.identity_key().unwrap();
    let storage = MemoryStorage::new();

    // Another PRF output: another passkey, or one asked with another input.
    let e = passkey_error(Device::create_from_passkey(
        storage.clone(),
        "alice",
        &wrap,
        &[1; 32],
        key,
    ));
    assert!(matches!(e, Error::Passkey(_)), "{e:?}");
    // The wrap of another account.
    let e = passkey_error(Device::create_from_passkey(
        storage.clone(),
        "bob",
        &wrap,
        &PRF,
        key,
    ));
    assert!(matches!(e, Error::Passkey(_)), "{e:?}");
    // The directory publishes another key: the wrap is of an identity from
    // before a fresh start.
    let fresh = account("alice");
    let e = passkey_error(Device::create_from_passkey(
        storage.clone(),
        "alice",
        &wrap,
        &PRF,
        fresh.identity_key().unwrap(),
    ));
    assert!(matches!(e, Error::Passkey(_)), "{e:?}");
    // A PRF output that is not 32 bytes.
    assert!(Device::create_from_passkey(storage.clone(), "alice", &wrap, &PRF[..16], key).is_err());
    // Nothing was saved by any of them.
    assert_eq!(storage.load().unwrap(), None);
    // The right one still works.
    Device::create_from_passkey(storage, "alice", &wrap, &PRF, key).unwrap();
}

#[test]
fn a_device_waiting_for_a_code_can_use_the_passkey_instead() {
    let alice = account("alice");
    let wrap = alice.seal_passkey_wrap(CREDENTIAL, &PRF).unwrap();
    let mut waiting = Device::create_device(MemoryStorage::new(), "alice").unwrap();
    let saved = waiting.export_state().to_vec();
    let fresh = account("alice");
    assert!(
        waiting
            .unlock_with_passkey(&wrap, &PRF, fresh.identity_key().unwrap())
            .is_err()
    );
    assert_eq!(
        waiting.export_state(),
        saved,
        "a refused unlock changes nothing"
    );
    assert!(waiting.certificate().is_none());
    waiting
        .unlock_with_passkey(&wrap, &PRF, alice.identity_key().unwrap())
        .unwrap();
    assert!(waiting.holds_identity());
    assert_eq!(waiting.identity_key(), alice.identity_key());
}

#[test]
fn a_code_approval_hands_the_identity_key_over() {
    let mut alice = account("alice");
    let mut phone = Device::create_device(MemoryStorage::new(), "alice").unwrap();
    let request = phone.certificate_request().unwrap().to_bytes();
    let cert = alice.certify_device(&request, NOW).unwrap();
    let sealed = alice.seal_identity_for(&request).unwrap();
    // Before the certificate there is nothing to check the key against.
    assert!(phone.install_identity(&sealed).is_err());
    phone.install_certificate(&cert.to_bytes()).unwrap();
    assert!(!phone.holds_identity());
    assert!(phone.seal_passkey_wrap(CREDENTIAL, &PRF).is_err());
    assert!(phone.seal_identity_for(&request).is_err());
    // Only the device that made the request can open the handover.
    let mut tablet = Device::create_device(MemoryStorage::new(), "alice").unwrap();
    let tablet_request = tablet.certificate_request().unwrap().to_bytes();
    let tablet_cert = alice.certify_device(&tablet_request, NOW).unwrap();
    tablet.install_certificate(&tablet_cert.to_bytes()).unwrap();
    assert!(tablet.install_identity(&sealed).is_err());
    // Another account's identity key, and another account's request, are refused.
    let bob = account("bob");
    assert!(bob.seal_identity_for(&request).is_err());
    let bobs = Device::create_device(MemoryStorage::new(), "bob").unwrap();
    let bob_request = bobs.certificate_request().unwrap().to_bytes();
    assert!(
        phone
            .install_identity(&bob.seal_identity_for(&bob_request).unwrap())
            .is_err()
    );
    let saved = phone.export_state().to_vec();
    let mut bent = sealed.clone();
    bent[40] ^= 1;
    assert!(phone.install_identity(&bent).is_err());
    assert_eq!(
        phone.export_state(),
        saved,
        "a refused handover changes nothing"
    );
    phone.install_identity(&sealed).unwrap();
    assert!(phone.holds_identity());
    phone.install_identity(&sealed).unwrap();
    // The phone can now turn a passkey on for the account.
    let wrap = phone.seal_passkey_wrap(CREDENTIAL, &PRF).unwrap();
    Device::create_from_passkey(
        MemoryStorage::new(),
        "alice",
        &wrap,
        &PRF,
        alice.identity_key().unwrap(),
    )
    .unwrap();
}

#[test]
fn an_approved_device_without_the_key_can_take_it_from_a_passkey() {
    let mut alice = account("alice");
    let mut phone = Device::create_device(MemoryStorage::new(), "alice").unwrap();
    let cert = alice
        .certify_device(&phone.certificate_request().unwrap().to_bytes(), NOW)
        .unwrap();
    phone.install_certificate(&cert.to_bytes()).unwrap();
    let before = phone.certificate().cloned();
    let wrap = alice.seal_passkey_wrap(CREDENTIAL, &PRF).unwrap();
    // Its pin, not the directory's key, decides.
    let other = account("alice");
    phone
        .unlock_with_passkey(&wrap, &PRF, other.identity_key().unwrap())
        .unwrap();
    assert!(phone.holds_identity());
    assert_eq!(
        phone.certificate().cloned(),
        before,
        "the certificate is kept"
    );
}

#[test]
fn the_account_record_moves_forward_only() {
    let mut alice = account("alice");
    let mut laptop = from_passkey(&alice);
    let json = r#"{"verified":[],"conversations":[],"devices":[]}"#;
    let one = alice.seal_account_record(json).unwrap();
    let opened = laptop.open_account_record(&one).unwrap();
    assert_eq!(opened.counter, 1);
    assert_eq!(opened.json, json);
    // The laptop writes the next one above what it saw. Sealing changes
    // nothing on the device: a record the server refused raises no counter.
    let two = laptop.seal_account_record(r#"{"verified":[]}"#).unwrap();
    let again = laptop.seal_account_record("{}").unwrap();
    assert_eq!(AccountRecord::from_bytes(&again).unwrap().counter, 2);
    laptop.open_account_record(&one).unwrap();
    assert_eq!(alice.open_account_record(&two).unwrap().counter, 2);
    laptop.open_account_record(&two).unwrap();
    // An older record is refused once a newer one was seen, on both.
    let e = passkey_error(alice.open_account_record(&one));
    assert!(matches!(e, Error::Passkey(_)), "{e:?}");
    assert!(laptop.open_account_record(&one).is_err());
    // The same record again is fine.
    alice.open_account_record(&two).unwrap();
    // The counter survives a restart.
    let mut reopened =
        Device::open(MemoryStorage::with_state(alice.export_state().to_vec())).unwrap();
    assert!(reopened.open_account_record(&one).is_err());
    let three = reopened.seal_account_record("{}").unwrap();
    assert_eq!(AccountRecord::from_bytes(&three).unwrap().counter, 3);

    // Another account, and a device without the identity key, cannot read it.
    let mut bob = account("bob");
    assert!(bob.open_account_record(&three).is_err());
    let mut phone = Device::create_device(MemoryStorage::new(), "alice").unwrap();
    let cert = alice
        .certify_device(&phone.certificate_request().unwrap().to_bytes(), NOW)
        .unwrap();
    phone.install_certificate(&cert.to_bytes()).unwrap();
    assert!(phone.open_account_record(&three).is_err());
    assert!(phone.seal_account_record("{}").is_err());
    // Only JSON objects are records.
    assert!(alice.seal_account_record("[]").is_err());
}

#[test]
fn the_peer_lets_a_passkey_device_into_a_direct_message() {
    let mut dir = Directory::new();
    let mut alice = published(&mut dir, "alice");
    let mut bob = published(&mut dir, "bob");
    let started = alice
        .start_dm("bob", &dir.claim("bob", vec![kp(&mut bob)]), &None, NOW)
        .unwrap();
    let g = started.group_id;
    bob.join_dm(&started.welcome).unwrap();

    // Alice's only device is gone; she adds a laptop with her passkey, which
    // signs itself into her list. Bob's client lets it in once Alice's own
    // devices had their minute.
    let mut laptop = from_passkey(&alice);
    drop(alice);
    dir.register(&laptop);
    dir.publish(&mut laptop, NOW);
    let seen = bob.admit("alice", &dir.entry("alice"), NOW).unwrap();
    assert_eq!(seen.work.len(), 1);
    assert_eq!(seen.work[0].add, vec![laptop.device_id()]);
    assert_eq!(seen.work[0].role, Role::Peer);
    assert!(!seen.work[0].add_due);
    let later = NOW + ADD_GRACE_MS;
    let seen = bob.admit("alice", &dir.entry("alice"), later).unwrap();
    assert!(seen.work[0].add_due);
    let added = bob
        .add_devices(
            &g,
            &[("alice".into(), dir.claim("alice", vec![kp(&mut laptop)]))],
            later,
        )
        .unwrap();
    bob.confirm_commit(&g).unwrap();
    laptop
        .join_dm(added.commit.welcome.as_ref().unwrap())
        .unwrap();
    let tags = bob
        .encrypt(&g, &Payload::text("welcome back").unwrap())
        .unwrap();
    assert_eq!(
        text(&laptop.receive(&tags[0], "bob").unwrap()),
        "welcome back"
    );
    let tags = laptop
        .encrypt(&g, &Payload::text("thanks").unwrap())
        .unwrap();
    assert_eq!(text(&bob.receive(&tags[0], "alice").unwrap()), "thanks");
}

#[test]
fn an_admin_lets_a_passkey_device_into_a_group() {
    let mut dir = Directory::new();
    let mut alice = published(&mut dir, "alice");
    let mut bob = published(&mut dir, "bob");
    let created = bob
        .create_group(
            "Weekend plans",
            &[("alice".into(), dir.claim("alice", vec![kp(&mut alice)]))],
            &None,
            NOW,
        )
        .unwrap();
    let g = created.group_id;
    alice.join_group(&created.welcome).unwrap();

    let mut laptop = from_passkey(&alice);
    dir.register(&laptop);
    dir.publish(&mut laptop, NOW);
    // Alice's own device would add it at once; Bob, an admin, after a
    // minute.
    let own = alice.admit("alice", &dir.entry("alice"), NOW).unwrap();
    assert_eq!((own.work[0].role, own.work[0].add_due), (Role::Own, true));
    let seen = bob
        .admit("alice", &dir.entry("alice"), NOW + ADD_GRACE_MS)
        .unwrap();
    assert_eq!(seen.work[0].role, Role::Admin);
    let added = bob
        .add_devices(
            &g,
            &[("alice".into(), dir.claim("alice", vec![kp(&mut laptop)]))],
            NOW + ADD_GRACE_MS,
        )
        .unwrap();
    let commit = added.commit;
    let resolution = bob
        .apply_candidates(&g, std::slice::from_ref(&commit.commit))
        .unwrap();
    assert!(resolution.accepted.is_some());
    alice.apply_candidates(&g, &[commit.commit]).unwrap();
    let joined = laptop.join_group(commit.welcome.as_ref().unwrap()).unwrap();
    assert!(joined.identity_changes.is_empty());
    let tags = bob.encrypt(&g, &Payload::text("hi all").unwrap()).unwrap();
    assert_eq!(text(&laptop.receive(&tags[0], "bob").unwrap()), "hi all");
    assert_eq!(text(&alice.receive(&tags[0], "bob").unwrap()), "hi all");
}

#[test]
fn a_handoff_carries_the_passkey_output_to_the_app() {
    let alice = account("alice");
    let wrap = alice.seal_passkey_wrap(CREDENTIAL, &PRF).unwrap();
    // The app makes a one-time key; the page seals the prompt's result to it.
    let key = HandoffKey::generate().unwrap();
    let sealed = seal_handoff(&key.public_key(), CREDENTIAL, &PRF).unwrap();
    let unlock = key.open(&sealed).unwrap();
    assert_eq!(unlock.credential_id, CREDENTIAL);
    assert_eq!(
        PasskeyWrap::from_bytes(&wrap).unwrap().credential_id,
        unlock.credential_id
    );
    let app = Device::create_from_handoff(
        MemoryStorage::new(),
        "alice",
        &wrap,
        &unlock,
        alice.identity_key().unwrap(),
    )
    .unwrap();
    assert!(app.holds_identity());
    assert!(HandoffKey::generate().unwrap().open(&sealed).is_err());

    // The wrap must be of the hand-off's passkey.
    let other_wrap = alice.seal_passkey_wrap(b"credential-2", &PRF).unwrap();
    assert!(
        Device::create_from_handoff(
            MemoryStorage::new(),
            "alice",
            &other_wrap,
            &unlock,
            alice.identity_key().unwrap(),
        )
        .is_err()
    );
    // A device waiting for a code can use a hand-off too.
    let mut waiting = Device::create_device(MemoryStorage::new(), "alice").unwrap();
    waiting
        .unlock_with_handoff(&wrap, &unlock, alice.identity_key().unwrap())
        .unwrap();
    assert!(waiting.holds_identity());
}

#[test]
fn a_desktop_app_turns_a_passkey_on_from_a_handoff_with_its_secret() {
    const SECRET: [u8; 32] = [0x77; 32];
    let app = account("alice");
    // The app makes a one-time key and gets a hand-off secret from its
    // server for the passkey the person turns on; the page gets the secret
    // with an assertion of that passkey and seals it with the prompt's
    // result.
    let key = HandoffKey::generate().unwrap();
    let sealed = seal_handoff_with_secret(&key.public_key(), CREDENTIAL, &PRF, &SECRET).unwrap();
    let unlock = key.open_with_secret(&sealed, &SECRET, CREDENTIAL).unwrap();
    assert_eq!(unlock.credential_id, CREDENTIAL);
    let wrap = app.seal_passkey_wrap_from_handoff(&unlock).unwrap();
    assert_eq!(
        PasskeyWrap::from_bytes(&wrap).unwrap().credential_id,
        CREDENTIAL
    );
    // A new device opens the wrap with the passkey itself.
    let laptop = Device::create_from_passkey(
        MemoryStorage::new(),
        "alice",
        &wrap,
        &PRF,
        app.identity_key().unwrap(),
    )
    .unwrap();
    assert_eq!(laptop.identity_key(), app.identity_key());

    // Only a device that holds the identity key seals a wrap.
    let waiting = Device::create_device(MemoryStorage::new(), "alice").unwrap();
    let key = HandoffKey::generate().unwrap();
    let sealed = seal_handoff_with_secret(&key.public_key(), CREDENTIAL, &PRF, &SECRET).unwrap();
    let unlock = key.open_with_secret(&sealed, &SECRET, CREDENTIAL).unwrap();
    assert!(waiting.seal_passkey_wrap_from_handoff(&unlock).is_err());
}

#[test]
fn a_forged_handoff_cannot_turn_a_passkey_on() {
    const SECRET: [u8; 32] = [0x77; 32];
    const FORGED: [u8; 32] = [0x66; 32];
    // Anyone who reads the app's public key can seal to it, but without the
    // hand-off secret the app expects the hand-off seals no wrap.
    let key = HandoffKey::generate().unwrap();
    let forged = seal_handoff(&key.public_key(), CREDENTIAL, &FORGED).unwrap();
    assert!(matches!(
        key.open_with_secret(&forged, &SECRET, CREDENTIAL),
        Err(Error::Passkey(_))
    ));
    let key = HandoffKey::generate().unwrap();
    let mut wrong = SECRET;
    wrong[0] ^= 1;
    let forged = seal_handoff_with_secret(&key.public_key(), CREDENTIAL, &FORGED, &wrong).unwrap();
    assert!(matches!(
        key.open_with_secret(&forged, &SECRET, CREDENTIAL),
        Err(Error::Passkey(_))
    ));
    // The right secret, but a prompt of another passkey than the one the
    // person turns on: refused, so that no wrap lands in the wrong slot.
    let key = HandoffKey::generate().unwrap();
    let other =
        seal_handoff_with_secret(&key.public_key(), b"credential-2", &PRF, &SECRET).unwrap();
    assert!(matches!(
        key.open_with_secret(&other, &SECRET, CREDENTIAL),
        Err(Error::Passkey(_))
    ));
}

#[test]
fn two_holders_signing_at_once_converge_on_one_device_list() {
    let mut dir = Directory::new();
    let mut alice = published(&mut dir, "alice");
    let mut laptop = from_passkey(&alice);
    dir.register(&laptop);
    let mut bob = published(&mut dir, "bob");
    bob.admit("alice", &dir.entry("alice"), NOW).unwrap();

    // At the same time, Alice approves a phone and the laptop adds itself:
    // both sign counter 2.
    let mut phone = Device::create_device(MemoryStorage::new(), "alice").unwrap();
    let cert = alice
        .certify_device(&phone.certificate_request().unwrap().to_bytes(), NOW)
        .unwrap();
    phone.install_certificate(&cert.to_bytes()).unwrap();
    dir.register(&phone);
    let step = |d: &mut Dev, dir: &Directory| match d.next_device_list(&dir.entry("alice"), NOW) {
        Ok(ListStep::Publish { list, counter }) => (list, counter),
        other => panic!("{other:?}"),
    };
    let (alices, a_counter) = step(&mut alice, &dir);
    let (laptops, l_counter) = step(&mut laptop, &dir);
    assert_eq!((a_counter, l_counter), (2, 2));

    // The server keeps the first it received, Alice's, and refuses the
    // laptop's. The laptop reads the server's list and signs its change
    // again on top of it.
    assert!(dir.offer_list("alice", &alices));
    assert!(!dir.offer_list("alice", &laptops));
    let (merged, counter) = step(&mut laptop, &dir);
    assert_eq!(counter, 3);
    assert!(dir.offer_list("alice", &merged));
    for d in [&mut alice, &mut laptop] {
        assert_eq!(
            d.next_device_list(&dir.entry("alice"), NOW).unwrap(),
            ListStep::Current
        );
    }
    let seen = bob.admit("alice", &dir.entry("alice"), NOW).unwrap();
    assert_eq!(seen.list, ListState::Checked { counter: 3 });
    assert_eq!(seen.devices.len(), 3);
    // The losing list stays refused once a newer one was seen.
    let mut losing = dir.entry("alice").unwrap();
    losing.device_list = Some(laptops);
    assert_eq!(
        bob.admit("alice", &Some(losing), NOW).unwrap().list,
        ListState::Refused(ListRefused::Older)
    );
}

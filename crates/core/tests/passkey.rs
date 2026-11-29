//! The identity key on more than one device: a device added with a
//! passkey, the identity key handed over with a code approval, the account
//! record, and letting the new device into existing conversations.

use ircord_e2ee::*;

type Dev = Device<MemoryStorage>;

const PRF: [u8; 32] = [0x5a; 32];
const CREDENTIAL: &[u8] = b"credential-1";

fn account(name: &str) -> Dev {
    Device::create_account(MemoryStorage::new(), name).unwrap()
}

/// `d` as the one device a caller expects a key package of.
fn only(d: &Dev) -> Vec<DeviceRef> {
    vec![d.device_ref()]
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

fn from_passkey(first: &Dev) -> Dev {
    let wrap = first.seal_passkey_wrap(CREDENTIAL, &PRF).unwrap();
    Device::create_from_passkey(
        MemoryStorage::new(),
        first.account(),
        &wrap,
        &PRF,
        first.identity_key().unwrap(),
    )
    .unwrap()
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
    let mut phone = Device::create_device(MemoryStorage::new(), "alice").unwrap();
    let cert = laptop
        .certify_device(&phone.certificate_request().unwrap().to_bytes())
        .unwrap();
    phone.install_certificate(&cert.to_bytes()).unwrap();

    // The saved state opens with the identity key.
    let reopened = Device::open(MemoryStorage::with_state(laptop.export_state().to_vec())).unwrap();
    assert!(reopened.holds_identity());
    assert_eq!(reopened.certificate(), laptop.certificate());
}

#[test]
fn a_passkey_device_signs_the_next_device_list() {
    let mut alice = account("alice");
    let mut laptop = from_passkey(&alice);
    let first = alice.sign_device_list(&[alice.device_id()]).unwrap();
    laptop.check_device_list(&first).unwrap();
    let ids = [alice.device_id(), laptop.device_id()];
    let next = laptop.sign_device_list(&ids).unwrap();
    let checked = alice.check_device_list(&next).unwrap();
    assert_eq!(checked.counter, 2);
    assert_eq!(checked.devices.len(), 2);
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
    let alice = account("alice");
    let mut phone = Device::create_device(MemoryStorage::new(), "alice").unwrap();
    let request = phone.certificate_request().unwrap().to_bytes();
    let cert = alice.certify_device(&request).unwrap();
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
    let tablet_cert = alice.certify_device(&tablet_request).unwrap();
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
    let alice = account("alice");
    let mut phone = Device::create_device(MemoryStorage::new(), "alice").unwrap();
    let cert = alice
        .certify_device(&phone.certificate_request().unwrap().to_bytes())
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
        .certify_device(&phone.certificate_request().unwrap().to_bytes())
        .unwrap();
    phone.install_certificate(&cert.to_bytes()).unwrap();
    assert!(phone.open_account_record(&three).is_err());
    assert!(phone.seal_account_record("{}").is_err());
    // Only JSON objects are records.
    assert!(alice.seal_account_record("[]").is_err());
}

#[test]
fn the_peer_lets_a_passkey_device_into_a_direct_message() {
    let mut alice = account("alice");
    let mut bob = account("bob");
    let started = alice.start_dm("bob", &[kp(&mut bob)], &only(&bob)).unwrap();
    let g = started.group_id;
    bob.join_dm(&started.welcome).unwrap();

    // Alice's only device is gone; she adds a laptop with her passkey, and
    // Bob's client lets it in.
    let mut laptop = from_passkey(&alice);
    let commit = bob
        .add_devices(&g, &[kp(&mut laptop)], &only(&laptop))
        .unwrap();
    bob.confirm_commit(&g).unwrap();
    laptop.join_dm(commit.welcome.as_ref().unwrap()).unwrap();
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
    let mut alice = account("alice");
    let mut bob = account("bob");
    let created = bob
        .create_group("Weekend plans", &[kp(&mut alice)], &only(&alice))
        .unwrap();
    let g = created.group_id;
    alice.join_group(&created.welcome).unwrap();

    let mut laptop = from_passkey(&alice);
    let commit = bob
        .add_devices(&g, &[kp(&mut laptop)], &only(&laptop))
        .unwrap();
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
fn two_holders_signing_at_once_converge_on_one_device_list() {
    let mut alice = account("alice");
    let mut laptop = from_passkey(&alice);
    let mut bob = account("bob");
    bob.pin_identity("alice", alice.identity_key().unwrap())
        .unwrap();
    let first = alice.sign_device_list(&[alice.device_id()]).unwrap();
    for d in [&mut laptop, &mut bob] {
        d.check_device_list(&first).unwrap();
    }
    alice.check_device_list(&first).unwrap();

    // At the same time, Alice approves a phone and the laptop adds itself:
    // both sign counter 2.
    let phone = Device::create_device(MemoryStorage::new(), "alice").unwrap();
    let alices = alice
        .sign_device_list(&[alice.device_id(), phone.device_id()])
        .unwrap();
    let laptops = laptop
        .sign_device_list(&[alice.device_id(), laptop.device_id()])
        .unwrap();
    assert_eq!(DeviceList::from_bytes(&alices).unwrap().counter, 2);
    assert_eq!(DeviceList::from_bytes(&laptops).unwrap().counter, 2);

    // The server keeps the first it received, Alice's, and refuses the
    // laptop's. Every device reads the server's list, and the laptop signs
    // its change again on top of it.
    for d in [&mut alice, &mut laptop, &mut bob] {
        d.check_device_list(&alices).unwrap();
    }
    let merged = laptop
        .sign_device_list(&[alice.device_id(), phone.device_id(), laptop.device_id()])
        .unwrap();
    assert_eq!(DeviceList::from_bytes(&merged).unwrap().counter, 3);
    for d in [&mut alice, &mut laptop, &mut bob] {
        let checked = d.check_device_list(&merged).unwrap();
        assert_eq!(checked.counter, 3);
        assert_eq!(checked.devices.len(), 3);
    }
    // The losing list stays refused once a newer one was seen.
    assert!(bob.check_device_list(&laptops).is_err());
}

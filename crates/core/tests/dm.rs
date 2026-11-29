//! Direct message state tests: the scenarios from the proposal's test plan.

use ircord_e2ee::*;

type Dev = Device<MemoryStorage>;

fn account(name: &str) -> Dev {
    Device::create_account(MemoryStorage::new(), name).unwrap()
}

/// The devices a caller expects key packages of.
fn devices(ds: &[&Dev]) -> Vec<DeviceRef> {
    ds.iter().map(|d| d.device_ref()).collect()
}

/// `d` as the one device a caller expects a key package of.
fn only(d: &Dev) -> Vec<DeviceRef> {
    devices(&[d])
}

/// A second device of `first`'s account, certified by `first`.
fn second_device(first: &Dev) -> Dev {
    let mut d = Device::create_device(MemoryStorage::new(), first.account()).unwrap();
    let cert = first
        .certify_device(&d.certificate_request().unwrap().to_bytes())
        .unwrap();
    d.install_certificate(&cert.to_bytes()).unwrap();
    d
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

fn send(from: &mut Dev, group: &GroupIdBytes, msg: &str) -> Vec<String> {
    from.encrypt(group, &Payload::text(msg).unwrap()).unwrap()
}

fn recv(to: &mut Dev, tag: &str, account: &str) -> String {
    text(&to.receive(tag, account).unwrap()).to_owned()
}

/// Alice and Bob, one device each, in a DM.
fn pair() -> (Dev, Dev, GroupIdBytes) {
    let mut alice = account("alice");
    let mut bob = account("bob");
    let kps = bob.key_packages(1).unwrap();
    let started = alice.start_dm("bob", &kps, &only(&bob)).unwrap();
    let joined = bob.join_dm(&started.welcome).unwrap();
    assert_eq!(joined.group_id, started.group_id);
    assert_eq!(joined.peer, "alice");
    (alice, bob, started.group_id)
}

#[test]
fn round_trip_both_ways() {
    let (mut alice, mut bob, g) = pair();
    let tags = send(&mut alice, &g, "hi bob");
    assert_eq!(tags.len(), 1);
    assert!(tags[0].starts_with("1.m."));
    assert_eq!(recv(&mut bob, &tags[0], "alice"), "hi bob");
    let tags = send(&mut bob, &g, "hi alice");
    assert_eq!(recv(&mut alice, &tags[0], "bob"), "hi alice");
    assert_eq!(alice.groups(), vec![(g.clone(), "bob".to_owned())]);
    assert_eq!(bob.groups(), vec![(g, "alice".to_owned())]);
}

#[test]
fn first_contact_pins_and_security_codes_match() {
    let (alice, bob, _) = pair();
    assert_eq!(
        alice.trust().get("bob").unwrap().identity_key,
        bob.identity_key().unwrap()
    );
    assert_eq!(
        bob.trust().get("alice").unwrap().identity_key,
        alice.identity_key().unwrap()
    );
    assert_eq!(
        alice.security_code("bob").unwrap(),
        bob.security_code("alice").unwrap()
    );
}

#[test]
fn auxiliary_events_use_class_a() {
    let (mut alice, mut bob, g) = pair();
    let target = MessageId([7; 16]);
    let reaction = Payload::new(Body::Reaction {
        target,
        emoji: "👍".into(),
        remove: false,
    })
    .unwrap();
    let tags = alice.encrypt(&g, &reaction).unwrap();
    assert!(tags[0].starts_with("1.a."));
    let Received::Message { payload, .. } = bob.receive(&tags[0], "alice").unwrap() else {
        panic!()
    };
    assert_eq!(payload, reaction);
}

#[test]
fn several_devices_per_account() {
    let mut alice = account("alice");
    let mut alice2 = second_device(&alice);
    let mut bob = account("bob");
    let mut bob2 = second_device(&bob);
    let mut kps = bob.key_packages(1).unwrap();
    kps.extend(bob2.key_packages(1).unwrap());
    kps.extend(alice2.key_packages(1).unwrap());
    let started = alice
        .start_dm("bob", &kps, &devices(&[&bob, &bob2, &alice2]))
        .unwrap();
    for d in [&mut alice2, &mut bob, &mut bob2] {
        d.join_dm(&started.welcome).unwrap();
    }
    let g = started.group_id;
    assert_eq!(alice.members(&g).unwrap().len(), 4);

    // One ciphertext reaches every device, including the sender's other one.
    let tags = send(&mut bob2, &g, "from bob's phone");
    for d in [&mut alice, &mut alice2, &mut bob] {
        assert_eq!(recv(d, &tags[0], "bob"), "from bob's phone");
    }
    // The sender's own echo is recognised, not decrypted.
    assert_eq!(
        bob2.receive(&tags[0], "bob").unwrap(),
        Received::Own {
            group_id: g.clone()
        }
    );
}

#[test]
fn sender_must_match_the_irc_account_and_a_failure_changes_nothing() {
    let (mut alice, mut bob, g) = pair();
    let tags = send(&mut alice, &g, "hi");
    assert!(matches!(
        bob.receive(&tags[0], "mallory"),
        Err(Error::SenderMismatch { .. })
    ));
    // The failed call was rolled back, so the message still decrypts.
    assert_eq!(recv(&mut bob, &tags[0], "alice"), "hi");
}

#[test]
fn replays_are_rejected() {
    let (mut alice, mut bob, g) = pair();
    let tags = send(&mut alice, &g, "once");
    assert_eq!(recv(&mut bob, &tags[0], "alice"), "once");
    assert!(bob.receive(&tags[0], "alice").is_err());
}

#[test]
fn a_flipped_class_or_a_changed_byte_is_detected() {
    let (mut alice, mut bob, g) = pair();
    let tags = send(&mut alice, &g, "hello");
    let flipped = tags[0].replacen("1.m.", "1.a.", 1);
    assert!(bob.receive(&flipped, "alice").is_err());
    let env = Envelope::parse(&tags[0]).unwrap();
    let n = env.mls_message.len();
    for i in [n - 1, n - 20, n / 2] {
        let mut bad = env.clone();
        bad.mls_message[i] ^= 1;
        assert!(bob.receive(&bad.encode(), "alice").is_err(), "byte {i}");
    }
    assert_eq!(recv(&mut bob, &tags[0], "alice"), "hello");
}

#[test]
fn gaps_and_reordering_within_an_epoch() {
    let (mut alice, mut bob, g) = pair();
    let t1 = send(&mut alice, &g, "one");
    let _lost = send(&mut alice, &g, "two");
    let t3 = send(&mut alice, &g, "three");
    assert_eq!(recv(&mut bob, &t3[0], "alice"), "three");
    assert_eq!(recv(&mut bob, &t1[0], "alice"), "one");
}

#[test]
fn long_messages_are_split_and_reassembled() {
    let (mut alice, mut bob, g) = pair();
    let long: String = "Lörem ipsüm dolor sit amet. ".repeat(400);
    let tags = send(&mut alice, &g, &long);
    assert!(tags.len() > 1);
    for t in &tags {
        assert!(t.len() <= DEFAULT_TAG_BUDGET, "{}", t.len());
    }
    let mut result = None;
    for (i, t) in tags.iter().enumerate().rev() {
        match bob.receive(t, "alice").unwrap() {
            Received::Partial { have, of, .. } => {
                assert_eq!(of as usize, tags.len());
                assert_eq!(have as usize, tags.len() - i);
            }
            r @ Received::Message { .. } => result = Some(text(&r).to_owned()),
            Received::Own { .. } => panic!(),
        }
    }
    assert_eq!(result.unwrap(), long);
}

#[test]
fn a_full_line_of_text_fits_one_tag() {
    let (mut alice, mut bob, g) = pair();
    // The largest single-part payload must still fit the budget.
    let tags = send(&mut alice, &g, &"x".repeat(2400));
    assert_eq!(tags.len(), 1);
    assert!(tags[0].len() <= DEFAULT_TAG_BUDGET);
    assert_eq!(recv(&mut bob, &tags[0], "alice").len(), 2400);
}

#[test]
fn adding_and_removing_a_device() {
    let (mut alice, mut bob, g) = pair();
    let mut bob2 = second_device(&bob);
    let kp = bob2.key_packages(1).unwrap();
    let commit = alice.add_devices(&g, &kp, &only(&bob2)).unwrap();
    assert_eq!(commit.epoch, 1);
    alice.confirm_commit(&g).unwrap();
    let applied = bob.process_commit(&commit.commit).unwrap();
    assert_eq!(applied.added.len(), 1);
    assert_eq!(applied.added[0].device_id, bob2.device_id());
    bob2.join_dm(commit.welcome.as_ref().unwrap()).unwrap();

    let tags = send(&mut alice, &g, "to all three");
    assert_eq!(recv(&mut bob, &tags[0], "alice"), "to all three");
    assert_eq!(recv(&mut bob2, &tags[0], "alice"), "to all three");

    // Bob signs out his second device.
    let target = DeviceRef {
        account: "bob".into(),
        device_id: bob2.device_id(),
    };
    let commit = bob
        .remove_devices(&g, std::slice::from_ref(&target))
        .unwrap();
    bob.confirm_commit(&g).unwrap();
    let applied = alice.process_commit(&commit.commit).unwrap();
    assert_eq!(applied.removed, vec![target]);
    assert!(!applied.removed_self);
    let applied = bob2.process_commit(&commit.commit).unwrap();
    assert!(applied.removed_self);
    assert!(!bob2.is_active(&g).unwrap());

    // The removed device reads nothing sent afterwards.
    let tags = send(&mut alice, &g, "after removal");
    assert_eq!(recv(&mut bob, &tags[0], "alice"), "after removal");
    assert!(bob2.receive(&tags[0], "alice").is_err());
}

#[test]
fn racing_commits_resolve_through_the_log() {
    let (mut alice, mut bob, g) = pair();
    let a = alice.self_update(&g).unwrap();
    let b = bob.self_update(&g).unwrap();
    assert_eq!(a.epoch, b.epoch);
    // The log accepts Alice's commit; Bob's loses the compare-and-swap.
    alice.confirm_commit(&g).unwrap();
    assert!(
        bob.process_commit(&a.commit).is_err(),
        "pending commit first"
    );
    bob.discard_commit(&g).unwrap();
    bob.process_commit(&a.commit).unwrap();
    // Bob retries at the new epoch.
    let b = bob.self_update(&g).unwrap();
    assert_eq!(b.epoch, a.epoch + 1);
    bob.confirm_commit(&g).unwrap();
    alice.process_commit(&b.commit).unwrap();
    assert_eq!(alice.epoch(&g).unwrap(), bob.epoch(&g).unwrap());
    let tags = send(&mut alice, &g, "in sync");
    assert_eq!(recv(&mut bob, &tags[0], "alice"), "in sync");
}

#[test]
fn messages_crossing_an_epoch_still_decrypt() {
    let (mut alice, mut bob, g) = pair();
    let before = send(&mut alice, &g, "sent before the commit");
    let c = bob.self_update(&g).unwrap();
    bob.confirm_commit(&g).unwrap();
    alice.process_commit(&c.commit).unwrap();
    let after = send(&mut alice, &g, "sent after");
    assert_eq!(recv(&mut bob, &after[0], "alice"), "sent after");
    assert_eq!(
        recv(&mut bob, &before[0], "alice"),
        "sent before the commit"
    );
}

#[test]
fn an_offline_device_catches_up_in_order() {
    let mut alice = account("alice");
    let mut bob = account("bob");
    let mut bob2 = second_device(&bob);
    let mut kps = bob.key_packages(1).unwrap();
    kps.extend(bob2.key_packages(1).unwrap());
    let started = alice
        .start_dm("bob", &kps, &devices(&[&bob, &bob2]))
        .unwrap();
    let g = started.group_id.clone();
    bob.join_dm(&started.welcome).unwrap();
    bob2.join_dm(&started.welcome).unwrap();

    // While bob2 is offline: messages and commits, in server order.
    let mut log: Vec<(bool, Vec<u8>, Option<String>)> = Vec::new();
    for round in 0..3 {
        let t = send(&mut alice, &g, &format!("message {round}"));
        log.push((false, Vec::new(), Some(t[0].clone())));
        bob.receive(&t[0], "alice").unwrap();
        let c = alice.self_update(&g).unwrap();
        alice.confirm_commit(&g).unwrap();
        bob.process_commit(&c.commit).unwrap();
        log.push((true, c.commit, None));
    }
    let mut seen = Vec::new();
    for (is_commit, commit, tag) in log {
        if is_commit {
            bob2.process_commit(&commit).unwrap();
        } else {
            seen.push(recv(&mut bob2, &tag.unwrap(), "alice"));
        }
    }
    assert_eq!(seen, vec!["message 0", "message 1", "message 2"]);
    assert_eq!(bob2.epoch(&g).unwrap(), alice.epoch(&g).unwrap());
}

#[test]
fn a_device_from_another_identity_is_rejected() {
    let (mut alice, _bob, g) = pair();
    // Someone with a different identity key claims to be bob.
    let mut fake_bob = account("bob");
    let kp = fake_bob.key_packages(1).unwrap();
    assert!(matches!(
        alice.add_devices(&g, &kp, &only(&fake_bob)),
        Err(Error::IdentityChanged { .. })
    ));
    assert!(matches!(
        alice.start_dm("bob", &kp, &only(&fake_bob)),
        Err(Error::IdentityChanged { .. })
    ));
}

/// The key directory's label for a key package is the server's word. A
/// server that hands over the package of bob's signed-out device as his
/// newly listed one does not get the signed-out device back in.
#[test]
fn a_key_package_relabelled_as_another_device_is_refused() {
    let (mut alice, bob, g) = pair();
    let mut bob2 = second_device(&bob);
    let mut signed_out = second_device(&bob);
    let listed = only(&bob2);
    let relabelled = signed_out.key_packages(1).unwrap();
    let epoch = alice.epoch(&g).unwrap();

    assert_eq!(
        alice.key_package_device(&relabelled[0]).unwrap(),
        only(&signed_out).remove(0)
    );
    assert!(matches!(
        alice.add_devices(&g, &relabelled, &listed),
        Err(Error::Membership(_))
    ));
    // One stray package refuses the whole call.
    let both = vec![
        bob2.key_packages(1).unwrap().remove(0),
        relabelled[0].clone(),
    ];
    assert!(matches!(
        alice.add_devices(&g, &both, &listed),
        Err(Error::Membership(_))
    ));
    assert_eq!(alice.epoch(&g).unwrap(), epoch);

    // The listed device's own package goes in.
    let real = bob2.key_packages(1).unwrap();
    assert_eq!(alice.key_package_device(&real[0]).unwrap(), listed[0]);
    let commit = alice.add_devices(&g, &real, &listed).unwrap();
    alice.confirm_commit(&g).unwrap();
    bob2.join_dm(commit.welcome.as_ref().unwrap()).unwrap();
    let tags = send(&mut alice, &g, "hi bob's phone");
    assert_eq!(recv(&mut bob2, &tags[0], "alice"), "hi bob's phone");
}

/// Starting a DM takes the devices the caller means to add, too: the
/// package of a signed-out device of bob's, labelled as his listed one,
/// starts nothing.
#[test]
fn a_dm_does_not_start_with_a_relabelled_key_package() {
    let mut alice = account("alice");
    let mut bob = account("bob");
    let mut signed_out = second_device(&bob);
    let relabelled = signed_out.key_packages(1).unwrap();
    assert!(matches!(
        alice.start_dm("bob", &relabelled, &only(&bob)),
        Err(Error::Membership(_))
    ));
    assert!(alice.groups().is_empty());
    assert!(alice.trust().get("bob").is_none());
    let started = alice
        .start_dm("bob", &bob.key_packages(1).unwrap(), &only(&bob))
        .unwrap();
    bob.join_dm(&started.welcome).unwrap();
}

#[test]
fn key_package_device_runs_the_leaf_check() {
    let (alice, _bob, _) = pair();
    assert!(matches!(
        alice.key_package_device(b"not a key package"),
        Err(Error::Malformed { .. })
    ));
    let mut fake_bob = account("bob");
    assert!(matches!(
        alice.key_package_device(&fake_bob.key_packages(1).unwrap()[0]),
        Err(Error::IdentityChanged { .. })
    ));
    // A first-seen account is named, and not pinned by asking.
    let mut carol = account("carol");
    let r = alice
        .key_package_device(&carol.key_packages(1).unwrap()[0])
        .unwrap();
    assert_eq!(r, only(&carol).remove(0));
    assert!(alice.trust().get("carol").is_none());
}

#[test]
fn an_uncertified_device_cannot_publish_or_join() {
    let mut pending = Device::create_device(MemoryStorage::new(), "bob").unwrap();
    assert!(pending.key_packages(1).is_err());
    // A certificate for another device is refused.
    let bob = account("bob");
    let other = Device::create_device(MemoryStorage::new(), "bob").unwrap();
    let cert = bob
        .certify_device(&other.certificate_request().unwrap().to_bytes())
        .unwrap();
    assert!(pending.install_certificate(&cert.to_bytes()).is_err());
    // A device without the identity key cannot certify.
    let bob2 = second_device(&bob);
    assert!(
        bob2.certify_device(&pending.certificate_request().unwrap().to_bytes())
            .is_err()
    );
}

#[test]
fn a_third_account_cannot_enter_a_dm() {
    let (mut alice, _bob, g) = pair();
    let mut carol = account("carol");
    let kp = carol.key_packages(1).unwrap();
    assert!(matches!(
        alice.add_devices(&g, &kp, &only(&carol)),
        Err(Error::Membership(_))
    ));
    let mut bob = account("bob");
    let mut kps = bob.key_packages(1).unwrap();
    kps.extend(carol.key_packages(1).unwrap());
    let mut alice = account("alice");
    assert!(matches!(
        alice.start_dm("bob", &kps, &devices(&[&bob, &carol])),
        Err(Error::Membership(_))
    ));
}

#[test]
fn starting_fresh_is_detected_and_can_be_accepted() {
    let (mut alice, _old_bob, g) = pair();
    alice.set_verified("bob", true).unwrap();
    let mut new_bob = account("bob");
    let kps = new_bob.key_packages(1).unwrap();
    let Err(Error::IdentityChanged { presented, .. }) =
        alice.start_dm("bob", &kps, &only(&new_bob))
    else {
        panic!("identity change not detected")
    };
    assert_eq!(presented, new_bob.identity_key().unwrap());
    // The old DM goes: its devices belong to the old identity.
    assert_eq!(
        alice.accept_identity_change("bob", presented).unwrap(),
        vec![g.clone()]
    );
    assert!(alice.groups().is_empty());
    assert!(!alice.trust().get("bob").unwrap().verified);
    let started = alice.start_dm("bob", &kps, &only(&new_bob)).unwrap();
    new_bob.join_dm(&started.welcome).unwrap();
    assert_ne!(started.group_id, g);
    let tags = send(&mut alice, &started.group_id, "welcome back");
    assert_eq!(recv(&mut new_bob, &tags[0], "alice"), "welcome back");
}

#[test]
fn state_survives_a_restart() {
    let (mut alice, bob, g) = pair();
    let saved = bob.export_state().to_vec();
    drop(bob);
    let mut bob = Device::open(MemoryStorage::with_state(saved)).unwrap();
    let tags = send(&mut alice, &g, "after restart");
    assert_eq!(recv(&mut bob, &tags[0], "alice"), "after restart");
    let tags = send(&mut bob, &g, "reply");
    assert_eq!(recv(&mut alice, &tags[0], "bob"), "reply");
}

#[test]
fn a_key_package_is_used_once() {
    let mut alice = account("alice");
    let mut carol = account("carol");
    let mut bob = account("bob");
    let kp = bob.key_packages(1).unwrap();
    let s1 = alice.start_dm("bob", &kp, &only(&bob)).unwrap();
    let s2 = carol.start_dm("bob", &kp, &only(&bob)).unwrap();
    bob.join_dm(&s1.welcome).unwrap();
    assert!(bob.join_dm(&s2.welcome).is_err());
    // The last-resort package serves any number of joins.
    let lr = bob.last_resort_key_package().unwrap();
    let s3 = carol
        .start_dm("bob", std::slice::from_ref(&lr), &only(&bob))
        .unwrap();
    let mut dave = account("dave");
    let s4 = dave.start_dm("bob", &[lr], &only(&bob)).unwrap();
    bob.join_dm(&s3.welcome).unwrap();
    bob.join_dm(&s4.welcome).unwrap();
}

#[test]
fn forgetting_a_group() {
    let (mut alice, _bob, g) = pair();
    alice.forget_group(&g).unwrap();
    assert!(alice.groups().is_empty());
    assert!(matches!(
        alice.encrypt(&g, &Payload::text("x").unwrap()),
        Err(Error::UnknownGroup)
    ));
}

#[test]
fn a_late_message_keeps_its_sender_after_the_slot_is_reused() {
    let mut alice = account("alice");
    let mut bob = account("bob");
    let mut bob2 = second_device(&bob);
    let mut kps = bob.key_packages(1).unwrap();
    kps.extend(bob2.key_packages(1).unwrap());
    let started = alice
        .start_dm("bob", &kps, &devices(&[&bob, &bob2]))
        .unwrap();
    let g = started.group_id;
    bob.join_dm(&started.welcome).unwrap();
    bob2.join_dm(&started.welcome).unwrap();
    // bob2 sends; the line is still in flight when bob2 is removed and a new
    // device of alice takes the empty slot.
    let late = send(&mut bob2, &g, "sent before removal");
    let target = DeviceRef {
        account: "bob".into(),
        device_id: bob2.device_id(),
    };
    alice
        .remove_devices(&g, std::slice::from_ref(&target))
        .unwrap();
    alice.confirm_commit(&g).unwrap();
    let mut alice2 = second_device(&alice);
    alice
        .add_devices(&g, &alice2.key_packages(1).unwrap(), &only(&alice2))
        .unwrap();
    alice.confirm_commit(&g).unwrap();
    // Credited under the IRC account that sent it, it reads as bob2's.
    let Received::Message { sender, .. } = alice.receive(&late[0], "bob").unwrap() else {
        panic!()
    };
    assert_eq!(sender, target);
}

#[test]
fn metadata_too_large_to_split_is_an_error_not_an_empty_send() {
    let (mut alice, _bob, g) = pair();
    let mut p = Payload::text("").unwrap();
    if let Body::Message { attachments, .. } = &mut p.body {
        for _ in 0..40 {
            attachments.push(Attachment {
                url: "https://files.example/".repeat(4),
                key: "k".repeat(43),
                sha256: "0".repeat(64),
                name: "file.png".into(),
                mime: "image/png".into(),
                size: 1,
                width: None,
                height: None,
            });
        }
    }
    assert!(matches!(alice.encrypt(&g, &p), Err(Error::TooLarge { .. })));
}

#[test]
fn the_tag_budget_cannot_exceed_what_receivers_accept() {
    let (mut alice, mut bob, g) = pair();
    assert!(alice.set_tag_budget(MAX_TAG_VALUE_LEN + 1).is_err());
    alice.set_tag_budget(MAX_TAG_VALUE_LEN).unwrap();
    let tags = send(&mut alice, &g, &"z".repeat(10_000));
    for t in &tags {
        assert!(t.len() <= MAX_TAG_VALUE_LEN);
    }
    let mut last = None;
    for t in &tags {
        last = Some(bob.receive(t, "alice").unwrap());
    }
    assert_eq!(text(&last.unwrap()).len(), 10_000);
}

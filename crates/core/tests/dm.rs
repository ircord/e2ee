//! Direct message state tests: the scenarios from the proposal's test plan.

use ircord_e2ee::testing::{Directory, NOW};
use ircord_e2ee::*;

type Dev = Device<MemoryStorage>;

/// A new account's first device, published to `dir` with its first list.
fn account(dir: &mut Directory, name: &str) -> Dev {
    let mut d = Device::create_account(MemoryStorage::new(), name).unwrap();
    dir.register(&d);
    dir.publish(&mut d, NOW);
    d
}

/// A second device of `first`'s account, certified by `first`, and the
/// list `first` signs with it.
fn second_device(dir: &mut Directory, first: &mut Dev) -> Dev {
    let mut d = Device::create_device(MemoryStorage::new(), first.account()).unwrap();
    let cert = first
        .certify_device(&d.certificate_request().unwrap().to_bytes(), NOW)
        .unwrap();
    d.install_certificate(&cert.to_bytes()).unwrap();
    dir.register(&d);
    dir.publish(first, NOW);
    d
}

/// The person signs `device` out on `on`: it is deleted on the server and
/// left out of the account's next list.
fn sign_out(dir: &mut Directory, on: &mut Dev, device: DeviceId) {
    on.sign_out(device).unwrap();
    dir.delete(on.account(), device);
    assert!(matches!(dir.publish(on, NOW), ListStep::Publish { .. }));
}

/// A claim of one key package of each device.
fn claim(dir: &Directory, ds: &mut [&mut Dev]) -> Fetched {
    let account = ds[0].account().to_owned();
    let kps = ds.iter_mut().map(|d| kp(d)).collect();
    dir.claim(&account, kps)
}

fn kp(d: &mut Dev) -> Vec<u8> {
    d.key_packages(1).unwrap().remove(0)
}

/// One answer per account, for `add_devices`.
fn answers(dir: &Directory, ds: &mut [&mut Dev]) -> Vec<(String, Fetched)> {
    vec![(ds[0].account().to_owned(), claim(dir, ds))]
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

/// Alice and Bob, one device each, in a DM, and their directory.
fn pair_in() -> (Directory, Dev, Dev, GroupIdBytes) {
    let mut dir = Directory::new();
    let mut alice = account(&mut dir, "alice");
    let mut bob = account(&mut dir, "bob");
    let started = alice
        .start_dm("bob", &claim(&dir, &mut [&mut bob]), &None, NOW)
        .unwrap();
    assert_eq!(started.added, vec![bob.device_ref()]);
    let joined = bob.join_dm(&started.welcome).unwrap();
    assert_eq!(joined.group_id, started.group_id);
    assert_eq!(joined.peer, "alice");
    (dir, alice, bob, started.group_id)
}

fn pair() -> (Dev, Dev, GroupIdBytes) {
    let (_, alice, bob, g) = pair_in();
    (alice, bob, g)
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
    let mut dir = Directory::new();
    let mut alice = account(&mut dir, "alice");
    let mut alice2 = second_device(&mut dir, &mut alice);
    let mut bob = account(&mut dir, "bob");
    let mut bob2 = second_device(&mut dir, &mut bob);
    let started = alice
        .start_dm(
            "bob",
            &claim(&dir, &mut [&mut bob, &mut bob2]),
            &claim(&dir, &mut [&mut alice2]),
            NOW,
        )
        .unwrap();
    assert_eq!(started.added.len(), 3);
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
    let (mut dir, mut alice, mut bob, g) = pair_in();
    let mut bob2 = second_device(&mut dir, &mut bob);
    let added = alice
        .add_devices(&g, &answers(&dir, &mut [&mut bob2]), NOW)
        .unwrap();
    assert_eq!(added.added, vec![bob2.device_ref()]);
    let commit = added.commit;
    assert_eq!(commit.epoch, 1);
    alice.confirm_commit(&g).unwrap();
    let applied = bob.process_commit(&commit.commit).unwrap();
    assert_eq!(applied.added.len(), 1);
    assert_eq!(applied.added[0].device_id, bob2.device_id());
    bob2.join_dm(commit.welcome.as_ref().unwrap()).unwrap();

    let tags = send(&mut alice, &g, "to all three");
    assert_eq!(recv(&mut bob, &tags[0], "alice"), "to all three");
    assert_eq!(recv(&mut bob2, &tags[0], "alice"), "to all three");

    // Bob signs out his second device, and removes what his list dropped.
    let target = bob2.device_ref();
    sign_out(&mut dir, &mut bob, bob2.device_id());
    let commit = bob.remove_unlisted(&g, "bob").unwrap();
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
    let mut dir = Directory::new();
    let mut alice = account(&mut dir, "alice");
    let mut bob = account(&mut dir, "bob");
    let mut bob2 = second_device(&mut dir, &mut bob);
    let started = alice
        .start_dm("bob", &claim(&dir, &mut [&mut bob, &mut bob2]), &None, NOW)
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
    let (dir, mut alice, mut bob, g) = pair_in();
    // Someone with a different identity key claims to be bob, with a
    // directory of their own.
    let mut elsewhere = Directory::new();
    let mut fake_bob = account(&mut elsewhere, "bob");
    let fake = elsewhere.claim("bob", vec![kp(&mut fake_bob)]);
    assert!(matches!(
        alice.add_devices(&g, &[("bob".into(), fake.clone())], NOW),
        Err(Error::IdentityChanged { .. })
    ));
    assert!(matches!(
        alice.start_dm("bob", &fake, &None, NOW),
        Err(Error::IdentityChanged { .. })
    ));
    // In bob's own answer, the stranger's package holds back only itself.
    let mixed = dir.claim("bob", vec![kp(&mut fake_bob), kp(&mut bob)]);
    let started = alice.start_dm("bob", &mixed, &None, NOW).unwrap();
    assert_eq!(started.added, vec![bob.device_ref()]);
    assert_eq!(
        started.admissions[0].held,
        vec![Held {
            device: Some(fake_bob.device_ref()),
            why: HeldWhy::IdentityChanged,
        }]
    );
}

/// The key directory's label for a key package is the server's word, and
/// never reaches the core. A server that hands over the package of bob's
/// signed-out device does not get it back in.
#[test]
fn the_key_package_of_a_signed_out_device_is_held_back() {
    let (mut dir, mut alice, mut bob, g) = pair_in();
    let mut bob2 = second_device(&mut dir, &mut bob);
    let mut signed_out = second_device(&mut dir, &mut bob);
    sign_out(&mut dir, &mut bob, signed_out.device_id());
    let epoch = alice.epoch(&g).unwrap();

    let stale = dir.claim("bob", vec![kp(&mut signed_out)]);
    let Err(Error::NotAdmitted(admissions)) = alice.add_devices(&g, &[("bob".into(), stale)], NOW)
    else {
        panic!("a signed-out device was added")
    };
    assert_eq!(
        admissions[0].held[0],
        Held {
            device: Some(signed_out.device_ref()),
            why: HeldWhy::NotListed,
        }
    );
    assert_eq!(alice.epoch(&g).unwrap(), epoch);

    // Next to the listed device's own package, it holds back only itself.
    let both = dir.claim("bob", vec![kp(&mut signed_out), kp(&mut bob2)]);
    let added = alice.add_devices(&g, &[("bob".into(), both)], NOW).unwrap();
    assert_eq!(added.added, vec![bob2.device_ref()]);
    alice.confirm_commit(&g).unwrap();
    bob2.join_dm(added.commit.welcome.as_ref().unwrap())
        .unwrap();
    let tags = send(&mut alice, &g, "hi bob's phone");
    assert_eq!(recv(&mut bob2, &tags[0], "alice"), "hi bob's phone");
    assert!(
        !alice
            .members(&g)
            .unwrap()
            .contains(&signed_out.device_ref())
    );
}

/// Starting a DM with only a signed-out device's package starts nothing,
/// and pins nothing.
#[test]
fn a_dm_does_not_start_with_a_signed_out_device() {
    let mut dir = Directory::new();
    let mut alice = account(&mut dir, "alice");
    let mut bob = account(&mut dir, "bob");
    let mut signed_out = second_device(&mut dir, &mut bob);
    sign_out(&mut dir, &mut bob, signed_out.device_id());
    assert!(matches!(
        alice.start_dm(
            "bob",
            &dir.claim("bob", vec![kp(&mut signed_out)]),
            &None,
            NOW
        ),
        Err(Error::NotAdmitted(_))
    ));
    assert!(alice.groups().is_empty());
    assert!(alice.trust().get("bob").is_none());
    let started = alice
        .start_dm("bob", &claim(&dir, &mut [&mut bob]), &None, NOW)
        .unwrap();
    bob.join_dm(&started.welcome).unwrap();
}

#[test]
fn a_bad_key_package_holds_back_only_itself() {
    let (dir, mut alice, mut bob, _) = pair_in();
    let mut elsewhere = Directory::new();
    let mut fake_bob = account(&mut elsewhere, "bob");
    let mut carol = account(&mut elsewhere, "carol");
    let answer = dir.claim(
        "bob",
        vec![
            b"not a key package".to_vec(),
            kp(&mut fake_bob),
            kp(&mut carol),
            kp(&mut bob),
        ],
    );
    let admission = alice.admit("bob", &answer, NOW).unwrap();
    assert_eq!(admission.ready, vec![bob.device_id()]);
    let why: Vec<HeldWhy> = admission.held.iter().map(|h| h.why).collect();
    assert_eq!(
        why,
        vec![
            HeldWhy::Invalid,
            HeldWhy::IdentityChanged,
            HeldWhy::OtherAccount
        ]
    );
    // An account seen only in a package is not pinned by it.
    assert!(alice.trust().get("carol").is_none());
}

#[test]
fn an_uncertified_device_cannot_publish_or_join() {
    let mut pending = Device::create_device(MemoryStorage::new(), "bob").unwrap();
    assert!(pending.key_packages(1).is_err());
    // A certificate for another device is refused.
    let mut dir = Directory::new();
    let mut bob = account(&mut dir, "bob");
    let other = Device::create_device(MemoryStorage::new(), "bob").unwrap();
    let cert = bob
        .certify_device(&other.certificate_request().unwrap().to_bytes(), NOW)
        .unwrap();
    assert!(pending.install_certificate(&cert.to_bytes()).is_err());
    // A device without the identity key cannot certify.
    let mut bob2 = second_device(&mut dir, &mut bob);
    assert!(
        bob2.certify_device(&pending.certificate_request().unwrap().to_bytes(), NOW)
            .is_err()
    );
}

#[test]
fn a_third_account_cannot_enter_a_dm() {
    let (mut dir, mut alice, mut bob, g) = pair_in();
    let mut carol = account(&mut dir, "carol");
    assert!(matches!(
        alice.add_devices(&g, &answers(&dir, &mut [&mut carol]), NOW),
        Err(Error::Membership(_))
    ));
    // Carol's package in Bob's answer is held back, not added.
    let answer = dir.claim("bob", vec![kp(&mut bob), kp(&mut carol)]);
    let started = alice.start_dm("bob", &answer, &None, NOW).unwrap();
    assert_eq!(started.added, vec![bob.device_ref()]);
    assert_eq!(started.admissions[0].held[0].why, HeldWhy::OtherAccount);
}

#[test]
fn starting_fresh_is_detected_and_can_be_accepted() {
    let (mut alice, _old_bob, g) = pair();
    alice.set_verified("bob", true).unwrap();
    // The server now holds the new identity's directory.
    let mut dir = Directory::new();
    let mut new_bob = account(&mut dir, "bob");
    let answer = claim(&dir, &mut [&mut new_bob]);
    let Err(Error::IdentityChanged { presented, .. }) = alice.start_dm("bob", &answer, &None, NOW)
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
    let started = alice.start_dm("bob", &answer, &None, NOW).unwrap();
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
    let mut dir = Directory::new();
    let mut alice = account(&mut dir, "alice");
    let mut carol = account(&mut dir, "carol");
    let mut bob = account(&mut dir, "bob");
    let once = claim(&dir, &mut [&mut bob]);
    let s1 = alice.start_dm("bob", &once, &None, NOW).unwrap();
    let s2 = carol.start_dm("bob", &once, &None, NOW).unwrap();
    bob.join_dm(&s1.welcome).unwrap();
    assert!(bob.join_dm(&s2.welcome).is_err());
    // The last-resort package serves any number of joins.
    let lr = dir.claim("bob", vec![bob.last_resort_key_package().unwrap()]);
    let s3 = carol.start_dm("bob", &lr, &None, NOW).unwrap();
    let mut dave = account(&mut dir, "dave");
    let s4 = dave.start_dm("bob", &lr, &None, NOW).unwrap();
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
    let mut dir = Directory::new();
    let mut alice = account(&mut dir, "alice");
    let mut bob = account(&mut dir, "bob");
    let mut bob2 = second_device(&mut dir, &mut bob);
    let started = alice
        .start_dm("bob", &claim(&dir, &mut [&mut bob, &mut bob2]), &None, NOW)
        .unwrap();
    let g = started.group_id;
    bob.join_dm(&started.welcome).unwrap();
    bob2.join_dm(&started.welcome).unwrap();
    // bob2 sends; the line is still in flight when bob2 is removed and a new
    // device of alice takes the empty slot.
    let late = send(&mut bob2, &g, "sent before removal");
    let target = bob2.device_ref();
    sign_out(&mut dir, &mut bob, bob2.device_id());
    alice.admit("bob", &dir.entry("bob"), NOW).unwrap();
    alice.remove_unlisted(&g, "bob").unwrap();
    alice.confirm_commit(&g).unwrap();
    let mut alice2 = second_device(&mut dir, &mut alice);
    alice
        .add_devices(&g, &answers(&dir, &mut [&mut alice2]), NOW)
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

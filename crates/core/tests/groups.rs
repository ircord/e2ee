//! Group tests: several accounts, candidate commits, the admin rule,
//! identity changes, device lists, rejoining, and state from phase 1.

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

/// A further device of `first`'s account, certified by `first`, and the
/// list `first` signs with it.
fn another_device(dir: &mut Directory, first: &mut Dev) -> Dev {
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

fn kp(d: &mut Dev) -> Vec<u8> {
    d.key_packages(1).unwrap().remove(0)
}

/// An account and a claim of one key package of each of its devices.
fn person(dir: &Directory, ds: &mut [&mut Dev]) -> (String, Fetched) {
    let account = ds[0].account().to_owned();
    let kps = ds.iter_mut().map(|d| kp(d)).collect();
    let claim = dir.claim(&account, kps);
    (account, claim)
}

/// A claim of one key package of each device, of one account.
fn claim(dir: &Directory, ds: &mut [&mut Dev]) -> Fetched {
    person(dir, ds).1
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

/// `from` says `msg`; every device in `to` reads it.
fn say(from: &mut Dev, to: &mut [&mut Dev], g: &GroupIdBytes, msg: &str) {
    let tags = from.encrypt(g, &Payload::text(msg).unwrap()).unwrap();
    let account = from.account().to_owned();
    for d in to.iter_mut() {
        assert_eq!(
            text(&d.receive(&tags[0], &account).unwrap()),
            msg,
            "{} reads {account}",
            d.account()
        );
    }
}

/// Every device ends at the same epoch with the same epoch authenticator.
fn assert_same_state(devs: &[&Dev], g: &GroupIdBytes) {
    let first = devs[0].epoch_authenticator(g).unwrap();
    let epoch = devs[0].epoch(g).unwrap();
    for d in devs {
        assert_eq!(d.epoch(g).unwrap(), epoch, "{} epoch", d.account());
        assert_eq!(
            d.epoch_authenticator(g).unwrap(),
            first,
            "{} state",
            d.account()
        );
    }
}

/// Every device settles the epoch from the same candidates. Returns the
/// index every one of them accepted.
fn settle(devs: &mut [&mut Dev], g: &GroupIdBytes, candidates: &[Vec<u8>]) -> usize {
    let mut winner = None;
    for d in devs.iter_mut() {
        let r = d.apply_candidates(g, candidates).unwrap();
        let (i, _) = r
            .accepted
            .unwrap_or_else(|| panic!("{} accepted no candidate: {:?}", d.account(), r.rejected));
        assert_eq!(
            *winner.get_or_insert(i),
            i,
            "{} picked another",
            d.account()
        );
    }
    winner.unwrap()
}

/// Alice (two devices, creator), Bob and Carol (one each) in a group, and
/// their directory.
struct Three {
    a1: Dev,
    a2: Dev,
    b1: Dev,
    c1: Dev,
    g: GroupIdBytes,
    dir: Directory,
}

fn three() -> Three {
    let mut dir = Directory::new();
    let mut a1 = account(&mut dir, "alice");
    let mut a2 = another_device(&mut dir, &mut a1);
    let mut b1 = account(&mut dir, "bob");
    let mut c1 = account(&mut dir, "carol");
    let people = [person(&dir, &mut [&mut b1]), person(&dir, &mut [&mut c1])];
    let created = a1
        .create_group("Weekend plans", &people, &claim(&dir, &mut [&mut a2]), NOW)
        .unwrap();
    assert_eq!(created.members.len(), 4);
    assert_eq!(created.added.len(), 3);
    for d in [&mut a2, &mut b1, &mut c1] {
        let j = d.join_group(&created.welcome).unwrap();
        assert_eq!(j.group_id, created.group_id);
        assert_eq!(j.settings.title, "Weekend plans");
        assert_eq!(j.settings.creator.account, "alice");
        assert_eq!(j.inviter.account, "alice");
        assert!(j.identity_changes.is_empty());
        assert!(!j.rejoined);
    }
    let g = created.group_id;
    assert_same_state(&[&a1, &a2, &b1, &c1], &g);
    Three {
        a1,
        a2,
        b1,
        c1,
        g,
        dir,
    }
}

/// The gate of the phase 2 build plan: in a group of three accounts, two
/// devices commit for the same epoch at once. Every device, the two
/// committers included, tries the two candidates in position order and
/// accepts the first; with either order, all end in the same state.
#[test]
fn competing_commits_settle_alike_in_either_order() {
    for order in [[0, 1], [1, 0]] {
        let Three {
            mut a1,
            mut a2,
            mut b1,
            mut c1,
            g,
            mut dir,
        } = three();
        let mut b2 = another_device(&mut dir, &mut b1);
        let epoch = b1.epoch(&g).unwrap();
        // Bob adds his second device; Carol updates her key. Both name the
        // same epoch.
        let bob = b1
            .add_devices(&g, &[person(&dir, &mut [&mut b2])], NOW)
            .unwrap()
            .commit;
        let carol = c1.self_update(&g).unwrap();
        assert_eq!((bob.epoch, carol.epoch), (epoch, epoch));
        let commits = [bob.commit.clone(), carol.commit.clone()];
        let candidates = [commits[order[0]].clone(), commits[order[1]].clone()];

        let won = settle(&mut [&mut a1, &mut a2, &mut b1, &mut c1], &g, &candidates);
        assert_eq!(won, 0, "the first acceptable candidate wins");
        assert_same_state(&[&a1, &a2, &b1, &c1], &g);
        assert_eq!(a1.epoch(&g).unwrap(), epoch + 1);

        // The committer that lost dropped its own commit and retries at the
        // new epoch; the winner's added device joins if Bob won.
        if order[0] == 0 {
            b2.join_group(bob.welcome.as_ref().unwrap()).unwrap();
            let again = c1.self_update(&g).unwrap();
            assert_eq!(again.epoch, epoch + 1);
            settle(
                &mut [&mut a1, &mut a2, &mut b1, &mut b2, &mut c1],
                &g,
                &[again.commit],
            );
            assert_same_state(&[&a1, &a2, &b1, &b2, &c1], &g);
            say(&mut b2, &mut [&mut a1, &mut a2, &mut c1], &g, "bob's phone");
        } else {
            let again = b1
                .add_devices(&g, &[person(&dir, &mut [&mut b2])], NOW)
                .unwrap()
                .commit;
            assert_eq!(again.epoch, epoch + 1);
            settle(
                &mut [&mut a1, &mut a2, &mut b1, &mut c1],
                &g,
                &[again.commit],
            );
            b2.join_group(again.welcome.as_ref().unwrap()).unwrap();
            assert_same_state(&[&a1, &a2, &b1, &b2, &c1], &g);
        }
        say(
            &mut c1,
            &mut [&mut a1, &mut a2, &mut b1, &mut b2],
            &g,
            "in step",
        );
        say(&mut a2, &mut [&mut a1, &mut b1, &mut c1], &g, "all of us");
    }
}

#[test]
fn an_invalid_first_candidate_is_skipped_by_every_device() {
    let Three {
        mut a1,
        mut a2,
        mut b1,
        mut c1,
        g,
        ..
    } = three();
    // Carol is no admin. Her core refuses to remove Bob ...
    assert!(matches!(
        c1.remove_accounts(&g, &["bob".into()]),
        Err(Error::NotAdmin(_))
    ));
    // ... so a tampered core makes the commit, and every device refuses it.
    let saved = c1.export_state().to_vec();
    let mut rogue = Device::open(MemoryStorage::with_state(saved)).unwrap();
    rogue.skip_own_checks_for_tests();
    let bad = rogue.remove_accounts(&g, &["bob".into()]).unwrap();
    let mut tampered = a2.self_update(&g).unwrap().commit;
    a2.discard_commit(&g).unwrap();
    let n = tampered.len();
    tampered[n - 1] ^= 1;
    let good = b1.self_update(&g).unwrap();

    let candidates = [bad.commit, tampered, good.commit];
    for d in [&mut a1, &mut a2, &mut c1] {
        let r = d.apply_candidates(&g, &candidates).unwrap();
        assert_eq!(r.accepted.as_ref().map(|(i, _)| *i), Some(2));
        if d.account() == "alice" {
            assert!(matches!(r.rejected[0], (0, Error::NotAdmin(_))), "{r:?}");
        }
        assert_eq!(r.rejected[1].0, 1);
    }
    let r = b1.apply_candidates(&g, &candidates).unwrap();
    assert!(matches!(r.accepted, Some((2, Accepted::Own { .. }))));
    assert_same_state(&[&a1, &a2, &b1, &c1], &g);
    say(&mut b1, &mut [&mut a1, &mut a2, &mut c1], &g, "still here");
}

#[test]
fn a_device_never_accepts_its_own_commit_once_dropped() {
    let Three {
        mut b1, mut c1, g, ..
    } = three();
    let bob = b1.self_update(&g).unwrap();
    b1.discard_commit(&g).unwrap();
    // The commit is valid for everyone else; Bob can no longer read it,
    // so he refuses it rather than guess (he then asks to rejoin).
    assert!(
        c1.apply_candidates(&g, core::slice::from_ref(&bob.commit))
            .unwrap()
            .accepted
            .is_some()
    );
    let r = b1.apply_candidates(&g, &[bob.commit]).unwrap();
    assert!(r.accepted.is_none());
    assert!(matches!(r.rejected[0], (0, Error::State(_))));
}

#[test]
fn a_group_of_four_accounts_and_seven_devices() {
    let mut dir = Directory::new();
    let mut a1 = account(&mut dir, "alice");
    let mut a2 = another_device(&mut dir, &mut a1);
    let mut b1 = account(&mut dir, "bob");
    let mut b2 = another_device(&mut dir, &mut b1);
    let mut c1 = account(&mut dir, "carol");
    let mut c2 = another_device(&mut dir, &mut c1);
    let mut d1 = account(&mut dir, "dave");
    let people = [
        person(&dir, &mut [&mut b1, &mut b2]),
        person(&dir, &mut [&mut c1, &mut c2]),
    ];
    let created = a1
        .create_group("Four", &people, &claim(&dir, &mut [&mut a2]), NOW)
        .unwrap();
    for d in [&mut a2, &mut b1, &mut b2, &mut c1, &mut c2] {
        d.join_group(&created.welcome).unwrap();
    }
    let g = created.group_id;
    say(
        &mut c2,
        &mut [&mut a1, &mut a2, &mut b1, &mut b2, &mut c1],
        &g,
        "hello group",
    );

    // Alice adds Dave.
    let add = a1
        .add_devices(&g, &[person(&dir, &mut [&mut d1])], NOW)
        .unwrap()
        .commit;
    settle(
        &mut [&mut a1, &mut a2, &mut b1, &mut b2, &mut c1, &mut c2],
        &g,
        core::slice::from_ref(&add.commit),
    );
    d1.join_group(add.welcome.as_ref().unwrap()).unwrap();
    assert_eq!(a1.members(&g).unwrap().len(), 7);
    say(
        &mut d1,
        &mut [&mut a1, &mut a2, &mut b1, &mut b2, &mut c1, &mut c2],
        &g,
        "hi, I'm dave",
    );

    // Alice renames the group and makes Bob an admin.
    let rename = a1.set_group_title(&g, "Four of us").unwrap();
    let r = settle(
        &mut [
            &mut a1, &mut a2, &mut b1, &mut b2, &mut c1, &mut c2, &mut d1,
        ],
        &g,
        &[rename.commit],
    );
    assert_eq!(r, 0);
    assert_eq!(d1.group_settings(&g).unwrap().title, "Four of us");
    let admin = a1.set_admin(&g, "bob", true).unwrap();
    let mut seen = None;
    for d in [&mut a2, &mut b1, &mut b2, &mut c1, &mut c2, &mut d1] {
        let r = d
            .apply_candidates(&g, core::slice::from_ref(&admin.commit))
            .unwrap();
        let Some((0, Accepted::Applied(applied))) = r.accepted else {
            panic!("{r:?}")
        };
        seen = applied.settings;
    }
    a1.apply_candidates(&g, &[admin.commit]).unwrap();
    assert_eq!(seen.unwrap().admins[0].account, "bob");
    assert_eq!(c1.admins(&g).unwrap().len(), 2);

    // Bob, now an admin, removes Carol: her devices read nothing after.
    let remove = b1.remove_accounts(&g, &["carol".into()]).unwrap();
    let mut c_seen = None;
    for d in [&mut c1, &mut c2] {
        let r = d
            .apply_candidates(&g, core::slice::from_ref(&remove.commit))
            .unwrap();
        let Some((0, Accepted::Applied(applied))) = r.accepted else {
            panic!("{r:?}")
        };
        assert!(applied.removed_self);
        c_seen = Some(applied.removed.len());
    }
    assert_eq!(c_seen, Some(2));
    settle(
        &mut [&mut a1, &mut a2, &mut b1, &mut b2, &mut d1],
        &g,
        &[remove.commit],
    );
    assert!(!c1.is_active(&g).unwrap());
    let tags = a1
        .encrypt(&g, &Payload::text("without carol").unwrap())
        .unwrap();
    assert!(c1.receive(&tags[0], "alice").is_err());
    assert!(c2.receive(&tags[0], "alice").is_err());
    assert_eq!(
        text(&d1.receive(&tags[0], "alice").unwrap()),
        "without carol"
    );

    // Dave leaves: he says so, and an admin removes him.
    let left = Payload::new(Body::Control {
        op: ControlOp::Left,
    })
    .unwrap();
    let tags = d1.encrypt(&g, &left).unwrap();
    let Received::Message { payload, .. } = a1.receive(&tags[0], "dave").unwrap() else {
        panic!()
    };
    assert_eq!(
        payload.body,
        Body::Control {
            op: ControlOp::Left
        }
    );
    let remove = a1.remove_accounts(&g, &["dave".into()]).unwrap();
    settle(
        &mut [&mut a1, &mut a2, &mut b1, &mut b2, &mut d1],
        &g,
        &[remove.commit],
    );
    assert_eq!(a1.members(&g).unwrap().len(), 4);
    assert_same_state(&[&a1, &a2, &b1, &b2], &g);
}

#[test]
fn the_admin_rule() {
    let Three {
        mut a1,
        mut a2,
        mut b1,
        mut c1,
        g,
        mut dir,
    } = three();
    let mut d1 = account(&mut dir, "dave");
    let mut c2 = another_device(&mut dir, &mut c1);
    // A member who is no admin cannot add or remove other accounts, or
    // change the settings ...
    assert!(matches!(
        b1.add_devices(&g, &[person(&dir, &mut [&mut d1])], NOW),
        Err(Error::NotAdmin(_))
    ));
    assert!(matches!(
        b1.remove_accounts(&g, &["carol".into()]),
        Err(Error::NotAdmin(_))
    ));
    assert!(matches!(
        b1.set_group_title(&g, "mine"),
        Err(Error::NotAdmin(_))
    ));
    assert_eq!(b1.epoch(&g).unwrap(), a1.epoch(&g).unwrap());
    // ... but manages the devices of its own account.
    let add = c1
        .add_devices(&g, &[person(&dir, &mut [&mut c2])], NOW)
        .unwrap()
        .commit;
    settle(&mut [&mut a1, &mut a2, &mut b1, &mut c1], &g, &[add.commit]);
    c2.join_group(add.welcome.as_ref().unwrap()).unwrap();
    sign_out(&mut dir, &mut c1, c2.device_id());
    let remove = c1.remove_unlisted(&g, "carol").unwrap();
    settle(
        &mut [&mut a1, &mut a2, &mut b1, &mut c1],
        &g,
        &[remove.commit],
    );
    // An admin who is not the creator cannot name admins.
    let make = a1.set_admin(&g, "bob", true).unwrap();
    settle(
        &mut [&mut a1, &mut a2, &mut b1, &mut c1],
        &g,
        &[make.commit],
    );
    assert!(matches!(
        b1.set_admin(&g, "carol", true),
        Err(Error::NotAdmin(_))
    ));
    let rename = b1.set_group_title(&g, "bob was here").unwrap();
    settle(
        &mut [&mut a1, &mut a2, &mut b1, &mut c1],
        &g,
        &[rename.commit],
    );

    // The creator hands the group over to Bob.
    let hand = a1.hand_over(&g, "bob").unwrap();
    settle(
        &mut [&mut a1, &mut a2, &mut b1, &mut c1],
        &g,
        &[hand.commit],
    );
    let s = c1.group_settings(&g).unwrap();
    assert_eq!(s.creator.account, "bob");
    assert_eq!(s.admins[0].account, "alice");
    // Bob demotes Alice and removes her: no admin entry but Bob is left.
    let demote = b1.set_admin(&g, "alice", false).unwrap();
    settle(
        &mut [&mut a1, &mut a2, &mut b1, &mut c1],
        &g,
        &[demote.commit],
    );
    let remove = b1.remove_accounts(&g, &["alice".into()]).unwrap();
    settle(
        &mut [&mut a1, &mut a2, &mut b1, &mut c1],
        &g,
        &[remove.commit],
    );
    assert_eq!(c1.admins(&g).unwrap()[0].account, "bob");
}

#[test]
fn a_group_without_admins_falls_back_to_its_first_member() {
    let mut dir = Directory::new();
    let mut a1 = account(&mut dir, "alice");
    let mut b1 = account(&mut dir, "bob");
    let mut c1 = account(&mut dir, "carol");
    let people = [person(&dir, &mut [&mut b1]), person(&dir, &mut [&mut c1])];
    let created = a1.create_group("Fallback", &people, &None, NOW).unwrap();
    let g = created.group_id;
    for d in [&mut b1, &mut c1] {
        d.join_group(&created.welcome).unwrap();
    }
    // Alice makes Bob an admin, Bob removes Alice the creator, and with no
    // creator left Bob, as an admin, removes himself from the admins.
    let make = a1.set_admin(&g, "bob", true).unwrap();
    settle(&mut [&mut a1, &mut b1, &mut c1], &g, &[make.commit]);
    let remove = b1.remove_accounts(&g, &["alice".into()]).unwrap();
    settle(&mut [&mut a1, &mut b1, &mut c1], &g, &[remove.commit]);
    let drop = b1.set_admin(&g, "bob", false).unwrap();
    settle(&mut [&mut b1, &mut c1], &g, &[drop.commit]);
    // Nobody named in the settings is left: the member at the lowest
    // position acts as admin, the same one on every device.
    let fallback = b1.admins(&g).unwrap();
    assert_eq!(fallback, c1.admins(&g).unwrap());
    assert_eq!(fallback.len(), 1);
    let (admin, other) = if fallback[0].account == "bob" {
        (&mut b1, &mut c1)
    } else {
        (&mut c1, &mut b1)
    };
    let other_name = other.account().to_owned();
    assert!(matches!(
        other.set_group_title(&g, "no"),
        Err(Error::NotAdmin(_))
    ));
    let rename = admin.set_group_title(&g, "Fallback works").unwrap();
    let mut devs = [admin, other];
    settle(&mut devs, &g, &[rename.commit]);
    assert_eq!(devs[1].group_settings(&g).unwrap().title, "Fallback works");
    assert_ne!(devs[0].account(), other_name);
}

#[test]
fn an_identity_change_in_a_group_is_applied_and_reported() {
    let Three {
        mut a1,
        mut a2,
        mut b1,
        mut c1,
        g,
        ..
    } = three();
    // Carol verified Bob.
    c1.set_verified("bob", true).unwrap();
    // Bob starts fresh: a new identity, new devices, a new directory.
    let mut fresh_dir = Directory::new();
    let mut fresh = account(&mut fresh_dir, "bob");
    let fresh_key = fresh.identity_key().unwrap();
    // Alice, the admin, acknowledges the change, then lets Bob back in.
    assert!(matches!(
        a1.let_back_in(&g, "bob", &claim(&fresh_dir, &mut [&mut fresh]), NOW),
        Err(Error::IdentityChanged { .. })
    ));
    a1.accept_identity_change("bob", fresh_key).unwrap();
    let back = a1
        .let_back_in(&g, "bob", &claim(&fresh_dir, &mut [&mut fresh]), NOW)
        .unwrap()
        .commit;
    // Every member applies it, whatever it had pinned; Carol and Alice's
    // second device report the change.
    for d in [&mut a2, &mut c1, &mut b1] {
        let r = d
            .apply_candidates(&g, core::slice::from_ref(&back.commit))
            .unwrap();
        let Some((0, Accepted::Applied(applied))) = r.accepted else {
            panic!("{} {r:?}", d.account())
        };
        if d.account() == "bob" {
            assert!(applied.removed_self);
        } else {
            assert_eq!(applied.identity_changes.len(), 1);
            assert_eq!(applied.identity_changes[0].presented, fresh_key);
        }
    }
    a1.apply_candidates(&g, core::slice::from_ref(&back.commit))
        .unwrap();
    let j = fresh.join_group(back.welcome.as_ref().unwrap()).unwrap();
    assert!(j.identity_changes.is_empty());
    assert_same_state(&[&a1, &a2, &c1, &fresh], &g);

    // Carol had verified Bob: she does not send, and does not read the new
    // Bob, until she acknowledges.
    assert!(matches!(
        c1.encrypt(&g, &Payload::text("paused").unwrap()),
        Err(Error::IdentityChanged { .. })
    ));
    let tags = fresh
        .encrypt(&g, &Payload::text("new me").unwrap())
        .unwrap();
    assert!(matches!(
        c1.receive(&tags[0], "bob"),
        Err(Error::IdentityChanged { .. })
    ));
    // Alice's second device had not verified Bob: it keeps sending.
    say(&mut a2, &mut [&mut a1, &mut fresh], &g, "a2 still sends");
    c1.accept_identity_change("bob", fresh_key).unwrap();
    assert!(c1.is_group(&g).unwrap(), "the group is kept");
    say(
        &mut c1,
        &mut [&mut a1, &mut a2, &mut fresh],
        &g,
        "welcome back",
    );
}

#[test]
fn device_lists_only_move_forward_and_name_dropped_devices() {
    let Three {
        mut a1,
        mut a2,
        mut b1,
        mut c1,
        g,
        mut dir,
    } = three();
    let a2_id = a2.device_id();
    let older = dir.entry("alice");
    // Signing records nothing: until the server takes a list and Alice
    // checks it, she signs the same counter again.
    a1.sign_out(a2_id).unwrap();
    dir.delete("alice", a2_id);
    let first = a1.next_device_list(&dir.entry("alice"), NOW).unwrap();
    let again = a1.next_device_list(&dir.entry("alice"), NOW).unwrap();
    assert_eq!(first, again);
    let ListStep::Publish { list, counter } = first else {
        panic!("{first:?}")
    };
    assert!(dir.offer_list("alice", &list));
    assert_eq!(
        a1.next_device_list(&dir.entry("alice"), NOW).unwrap(),
        ListStep::Current
    );
    // Bob, no admin, sees the drop and leaves it to Alice's own devices.
    let seen = b1.admit("alice", &dir.entry("alice"), NOW).unwrap();
    assert_eq!(seen.list, ListState::Checked { counter });
    assert_eq!(seen.devices, vec![a1.device_id()]);
    assert_eq!(
        seen.work,
        vec![Work {
            group_id: g.clone(),
            add: vec![],
            remove: vec![a2.device_ref()],
            role: Role::Member,
            add_due: false,
            remove_due: false,
        }]
    );
    // The older list is refused, and so is one of another identity.
    assert_eq!(
        b1.admit("alice", &older, NOW).unwrap().list,
        ListState::Refused(ListRefused::Older)
    );
    let mut elsewhere = Directory::new();
    account(&mut elsewhere, "alice");
    assert_eq!(
        b1.admit("alice", &elsewhere.entry("alice"), NOW)
            .unwrap()
            .list,
        ListState::Refused(ListRefused::IdentityChanged)
    );
    // Alice's own device removes the dropped one at once.
    let own = a1.admit("alice", &dir.entry("alice"), NOW).unwrap();
    assert_eq!(own.work[0].role, Role::Own);
    assert!(own.work[0].remove_due);
    let remove = a1.remove_unlisted(&g, "alice").unwrap();
    settle(
        &mut [&mut a1, &mut b1, &mut c1],
        &g,
        core::slice::from_ref(&remove.commit),
    );
    a2.apply_candidates(&g, &[remove.commit]).unwrap();
    assert!(!a2.is_active(&g).unwrap());
    // Nothing is left to remove.
    assert!(matches!(
        a1.remove_unlisted(&g, "alice"),
        Err(Error::Membership(_))
    ));
}

#[test]
fn a_key_package_from_before_groups_needs_an_update() {
    let mut dir = Directory::new();
    let mut a1 = account(&mut dir, "alice");
    let mut b1 = account(&mut dir, "bob");
    let old = b1.legacy_key_package_for_tests().unwrap();
    let Err(Error::NotAdmitted(admissions)) = a1.create_group(
        "Old",
        &[("bob".into(), dir.claim("bob", vec![old.clone()]))],
        &None,
        NOW,
    ) else {
        panic!("a key package from before groups joined a group")
    };
    assert_eq!(admissions[0].held[0].why, HeldWhy::NeedsUpdate);
    // It still starts a DM.
    let dm = a1
        .start_dm("bob", &dir.claim("bob", vec![old]), &None, NOW)
        .unwrap();
    b1.join_dm(&dm.welcome).unwrap();
}

#[test]
fn dm_and_group_welcomes_do_not_mix() {
    let mut dir = Directory::new();
    let mut a1 = account(&mut dir, "alice");
    let mut b1 = account(&mut dir, "bob");
    let mut c1 = account(&mut dir, "carol");
    let dm = a1
        .start_dm("bob", &claim(&dir, &mut [&mut b1]), &None, NOW)
        .unwrap();
    assert!(b1.join_group(&dm.welcome).is_err());
    b1.join_dm(&dm.welcome).unwrap();
    let group = a1
        .create_group("G", &[person(&dir, &mut [&mut c1])], &None, NOW)
        .unwrap();
    assert!(c1.join_dm(&group.welcome).is_err());
    c1.join_group(&group.welcome).unwrap();
    assert_eq!(a1.groups().len(), 1, "groups() lists DMs only");
    assert_eq!(a1.conversations().unwrap().len(), 2);
}

#[test]
fn a_device_that_fell_out_asks_back_in() {
    let Three {
        mut a1,
        mut a2,
        mut b1,
        mut c1,
        g,
        ..
    } = three();
    // Carol misses a commit and can no longer follow.
    let missed = a2.self_update(&g).unwrap();
    settle(&mut [&mut a1, &mut a2, &mut b1], &g, &[missed.commit]);
    let next = b1.self_update(&g).unwrap();
    settle(
        &mut [&mut a1, &mut a2, &mut b1],
        &g,
        core::slice::from_ref(&next.commit),
    );
    assert!(
        c1.apply_candidates(&g, &[next.commit])
            .unwrap()
            .accepted
            .is_none()
    );

    let request = c1.rejoin_request(&g).unwrap();
    // A forwarded request under another account is refused.
    assert!(matches!(
        a1.readmit(&g, &request, "mallory"),
        Err(Error::SenderMismatch { .. })
    ));
    // Bob is no admin and not Carol: he cannot readmit her.
    assert!(matches!(
        b1.readmit(&g, &request, "carol"),
        Err(Error::NotAdmin(_))
    ));
    let readmit = a1.readmit(&g, &request, "carol").unwrap();
    settle(&mut [&mut a1, &mut a2, &mut b1], &g, &[readmit.commit]);
    let j = c1.join_group(readmit.welcome.as_ref().unwrap()).unwrap();
    assert!(j.rejoined);
    assert_same_state(&[&a1, &a2, &b1, &c1], &g);
    say(&mut c1, &mut [&mut a1, &mut a2, &mut b1], &g, "back in");
    // The request is answered: the same Welcome is not taken twice.
    assert!(c1.join_group(readmit.welcome.as_ref().unwrap()).is_err());
}

#[test]
fn a_phase_1_state_opens_and_keeps_its_dm() {
    let unhex = |s: &serde_json::Value| -> Vec<u8> {
        let s = s.as_str().unwrap();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    };
    // dm.json holds a state saved by the phase 1 core, format 1.
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../../../test-vectors/dm.json")).unwrap();
    let state = unhex(&v["bob_state"]);
    assert_eq!(state[0], 1, "a format 1 state");
    let mut bob = Device::open(MemoryStorage::with_state(state)).unwrap();
    assert_eq!(
        bob.trust().get("bob").map(|p| p.identity_key),
        bob.identity_key(),
        "the format 1 pin is kept"
    );
    let joined = bob.join_dm(&unhex(&v["steps"][0]["welcome"])).unwrap();
    assert_eq!(bob.export_state()[0], 4, "saved as format 4");
    // Saved again, it is format 4 and opens.
    let again = Device::open(MemoryStorage::with_state(bob.export_state().to_vec())).unwrap();
    assert_eq!(again.groups(), vec![(joined.group_id, "alice".to_owned())]);
    assert!(!again.is_group(&again.groups()[0].0).unwrap());
}

/// An admin's client adds the device bob's device list names. A server
/// that puts another account's key package, or bob's signed-out device's,
/// into bob's answer gets neither into the group, and the other account is
/// not pinned.
#[test]
fn only_a_listed_device_of_the_account_enters_a_group() {
    let Three {
        mut a1,
        mut a2,
        mut b1,
        mut c1,
        g,
        mut dir,
    } = three();
    let mut b2 = another_device(&mut dir, &mut b1);
    let mut signed_out = another_device(&mut dir, &mut b1);
    sign_out(&mut dir, &mut b1, signed_out.device_id());
    let mut elsewhere = Directory::new();
    let mut mallory = account(&mut elsewhere, "mallory");
    let epoch = a1.epoch(&g).unwrap();

    let hostile = dir.claim("bob", vec![kp(&mut mallory), kp(&mut signed_out)]);
    let Err(Error::NotAdmitted(admissions)) = a1.add_devices(&g, &[("bob".into(), hostile)], NOW)
    else {
        panic!("a device bob's list does not name was added")
    };
    let why: Vec<HeldWhy> = admissions[0].held.iter().map(|h| h.why).collect();
    assert_eq!(
        why,
        vec![
            HeldWhy::OtherAccount,
            HeldWhy::NotListed,
            HeldWhy::NoKeyPackage,
            HeldWhy::NoKeyPackage
        ]
    );
    let mut waiting: Vec<DeviceRef> = admissions[0].held[2..]
        .iter()
        .filter_map(|h| h.device.clone())
        .collect();
    waiting.sort();
    let mut listed = vec![b1.device_ref(), b2.device_ref()];
    listed.sort();
    assert_eq!(waiting, listed, "the listed devices had no package");
    assert!(a1.trust().get("mallory").is_none());
    assert_eq!(a1.epoch(&g).unwrap(), epoch);

    let add = a1
        .add_devices(&g, &[person(&dir, &mut [&mut b2])], NOW)
        .unwrap()
        .commit;
    settle(&mut [&mut a1, &mut a2, &mut b1, &mut c1], &g, &[add.commit]);
    b2.join_group(add.welcome.as_ref().unwrap()).unwrap();
    assert_same_state(&[&a1, &a2, &b1, &b2, &c1], &g);
}

/// Creating a group adds only what the people's lists name: another
/// account's key package in bob's answer creates nothing and pins nobody.
#[test]
fn a_group_is_not_created_with_another_accounts_key_package() {
    let mut dir = Directory::new();
    let mut a1 = account(&mut dir, "alice");
    let mut b1 = account(&mut dir, "bob");
    let mut elsewhere = Directory::new();
    let mut mallory = account(&mut elsewhere, "mallory");
    let hostile = dir.claim("bob", vec![kp(&mut mallory)]);
    assert!(matches!(
        a1.create_group("Plans", &[("bob".into(), hostile)], &None, NOW),
        Err(Error::NotAdmitted(_))
    ));
    assert!(a1.conversations().unwrap().is_empty());
    assert!(a1.trust().get("mallory").is_none());
    assert!(a1.trust().device_list("bob").is_none(), "nothing recorded");
    let created = a1
        .create_group("Plans", &[person(&dir, &mut [&mut b1])], &None, NOW)
        .unwrap();
    b1.join_group(&created.welcome).unwrap();
}

/// Letting a person back in takes the devices of their new device list: a
/// signed-out device of the new identity stays out.
#[test]
fn a_signed_out_device_is_not_let_back_in() {
    let Three {
        mut a1,
        mut a2,
        mut b1,
        mut c1,
        g,
        ..
    } = three();
    let mut fresh_dir = Directory::new();
    let mut fresh = account(&mut fresh_dir, "bob");
    let mut signed_out = another_device(&mut fresh_dir, &mut fresh);
    sign_out(&mut fresh_dir, &mut fresh, signed_out.device_id());
    a1.accept_identity_change("bob", fresh.identity_key().unwrap())
        .unwrap();
    let epoch = a1.epoch(&g).unwrap();
    assert!(matches!(
        a1.let_back_in(
            &g,
            "bob",
            &fresh_dir.claim("bob", vec![kp(&mut signed_out)]),
            NOW
        ),
        Err(Error::NotAdmitted(_))
    ));
    assert_eq!(a1.epoch(&g).unwrap(), epoch);
    let back = a1
        .let_back_in(&g, "bob", &claim(&fresh_dir, &mut [&mut fresh]), NOW)
        .unwrap();
    assert_eq!(back.added, vec![fresh.device_ref()]);
    settle(
        &mut [&mut a1, &mut a2, &mut b1, &mut c1],
        &g,
        &[back.commit.commit],
    );
    fresh
        .join_group(back.commit.welcome.as_ref().unwrap())
        .unwrap();
}

#[test]
fn a_key_package_that_expires_never_enters_a_group() {
    let Three {
        mut a1,
        mut a2,
        mut b1,
        mut c1,
        g,
        mut dir,
    } = three();
    // Whether an expiring key package is still valid depends on each
    // device's clock, so groups take only key packages valid at any time.
    let mut d1 = account(&mut dir, "dave");
    let expiring = vec![(
        "dave".to_string(),
        dir.claim("dave", vec![d1.expiring_key_package_for_tests().unwrap()]),
    )];
    let Err(Error::NotAdmitted(admissions)) = a1.add_devices(&g, &expiring, NOW) else {
        panic!("an expiring key package was added")
    };
    assert_eq!(admissions[0].held[0].why, HeldWhy::Invalid);
    // A core that adds it anyway is refused by every member alike.
    let mut rogue = Device::open(MemoryStorage::with_state(a1.export_state().to_vec())).unwrap();
    rogue.skip_own_checks_for_tests();
    let bad = rogue.add_devices(&g, &expiring, NOW).unwrap().commit;
    for d in [&mut a2, &mut b1, &mut c1] {
        let r = d
            .apply_candidates(&g, core::slice::from_ref(&bad.commit))
            .unwrap();
        assert!(r.accepted.is_none(), "{}", d.account());
    }
    assert_same_state(&[&a1, &a2, &b1, &c1], &g);
}

#[test]
fn only_the_answer_to_its_own_request_replaces_a_group() {
    let Three {
        mut a1,
        mut a2,
        mut b1,
        mut c1,
        g,
        ..
    } = three();
    let missed = a2.self_update(&g).unwrap();
    settle(&mut [&mut a1, &mut a2, &mut b1], &g, &[missed.commit]);
    // Carol asks twice; only the Welcome for the newer request counts.
    let first = c1.rejoin_request(&g).unwrap();
    let second = c1.rejoin_request(&g).unwrap();
    let answer = a1.readmit(&g, &first, "carol").unwrap();
    settle(&mut [&mut a1, &mut a2, &mut b1], &g, &[answer.commit]);
    let before = c1.export_state().to_vec();
    assert!(c1.join_group(answer.welcome.as_ref().unwrap()).is_err());
    assert_eq!(c1.export_state(), before.as_slice(), "nothing changed");
    // A replayed request is not answered twice ...
    assert!(a1.readmit(&g, &first, "carol").is_err());
    // ... and the newer one lets her back in.
    let answer = a1.readmit(&g, &second, "carol").unwrap();
    settle(&mut [&mut a1, &mut a2, &mut b1], &g, &[answer.commit]);
    assert!(
        c1.join_group(answer.welcome.as_ref().unwrap())
            .unwrap()
            .rejoined
    );
    assert_same_state(&[&a1, &a2, &b1, &c1], &g);
}

#[test]
fn a_request_is_dropped_once_the_device_follows_again() {
    let Three {
        mut a1,
        mut a2,
        mut b1,
        mut c1,
        g,
        ..
    } = three();
    let request = c1.rejoin_request(&g).unwrap();
    let update = b1.self_update(&g).unwrap();
    settle(
        &mut [&mut a1, &mut a2, &mut b1, &mut c1],
        &g,
        &[update.commit],
    );
    // Carol followed the commit: her request no longer stands.
    let answer = a1.readmit(&g, &request, "carol").unwrap();
    settle(&mut [&mut a1, &mut a2, &mut b1], &g, &[answer.commit]);
    assert!(c1.join_group(answer.welcome.as_ref().unwrap()).is_err());
}

#[test]
fn a_group_does_not_take_confirm_commit() {
    let Three { mut b1, g, .. } = three();
    b1.self_update(&g).unwrap();
    assert!(matches!(b1.confirm_commit(&g), Err(Error::State(_))));
}

/// Storage whose saves fail while `fail` is set.
struct Flaky {
    inner: MemoryStorage,
    fail: std::rc::Rc<std::cell::Cell<bool>>,
}

impl Storage for Flaky {
    fn load(&self) -> Result<Option<Vec<u8>>, String> {
        self.inner.load()
    }

    fn save(&mut self, state: &[u8]) -> Result<(), String> {
        if self.fail.get() {
            return Err("disk full".into());
        }
        self.inner.save(state)
    }
}

#[test]
fn a_storage_failure_does_not_skip_a_candidate() {
    let Three {
        mut a2,
        mut b1,
        c1,
        g,
        ..
    } = three();
    let fail = std::rc::Rc::new(std::cell::Cell::new(false));
    let mut carol = Device::open(Flaky {
        inner: MemoryStorage::with_state(c1.export_state().to_vec()),
        fail: fail.clone(),
    })
    .unwrap();
    let first = b1.self_update(&g).unwrap();
    let second = a2.self_update(&g).unwrap();
    let candidates = [first.commit, second.commit];
    fail.set(true);
    assert!(matches!(
        carol.apply_candidates(&g, &candidates),
        Err(Error::Storage(_))
    ));
    fail.set(false);
    let r = carol.apply_candidates(&g, &candidates).unwrap();
    assert_eq!(r.accepted.map(|(i, _)| i), Some(0));
    b1.apply_candidates(&g, &candidates).unwrap();
    assert_eq!(
        carol.epoch_authenticator(&g).unwrap(),
        b1.epoch_authenticator(&g).unwrap()
    );
}

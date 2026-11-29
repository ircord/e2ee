//! Admission against a hostile server: what it may put into an answer, and
//! that no device it chose gets added, removed or signed. These are the
//! cases the clients' own checks were written for, now run against the one
//! decision in the core (`docs/wire.md` 7.4.5).

use ircord_e2ee::testing::{Directory, NOW};
use ircord_e2ee::*;

type Dev = Device<MemoryStorage>;

fn account(dir: &mut Directory, name: &str) -> Dev {
    let mut d = Device::create_account(MemoryStorage::new(), name).unwrap();
    dir.register(&d);
    dir.publish(&mut d, NOW);
    d
}

fn further(dir: &mut Directory, first: &mut Dev) -> Dev {
    let mut d = Device::create_device(MemoryStorage::new(), first.account()).unwrap();
    let cert = first
        .certify_device(&d.certificate_request().unwrap().to_bytes(), NOW)
        .unwrap();
    d.install_certificate(&cert.to_bytes()).unwrap();
    dir.register(&d);
    dir.publish(first, NOW);
    d
}

fn kp(d: &mut Dev) -> Vec<u8> {
    d.key_packages(1).unwrap().remove(0)
}

/// Alice; Bob with two listed devices and one he signed out (named by his
/// older list, left off the newest, still certified); Carol, another
/// account. Alice pinned Bob and Carol and checked Bob's newest list.
struct World {
    dir: Directory,
    alice: Dev,
    bob: Dev,
    bob2: Dev,
    signed_out: Dev,
    carol: Dev,
    /// Bob's answer while his older list was the newest.
    older: Fetched,
}

fn world() -> World {
    let mut dir = Directory::new();
    let mut alice = account(&mut dir, "alice");
    let mut bob = account(&mut dir, "bob");
    let bob2 = further(&mut dir, &mut bob);
    let signed_out = further(&mut dir, &mut bob);
    let older = dir.entry("bob");
    bob.sign_out(signed_out.device_id()).unwrap();
    dir.delete("bob", signed_out.device_id());
    assert!(matches!(
        dir.publish(&mut bob, NOW),
        ListStep::Publish { .. }
    ));
    let carol = account(&mut dir, "carol");
    alice.admit("carol", &dir.entry("carol"), NOW).unwrap();
    let checked = alice.admit("bob", &dir.entry("bob"), NOW).unwrap();
    let mut listed = vec![bob.device_id(), bob2.device_id()];
    listed.sort();
    assert_eq!(checked.devices, listed);
    World {
        dir,
        alice,
        bob,
        bob2,
        signed_out,
        carol,
        older,
    }
}

fn whys(a: &Admission) -> Vec<HeldWhy> {
    a.held.iter().map(|h| h.why).collect()
}

fn not_admitted<T: core::fmt::Debug>(r: Result<T>) -> Vec<Admission> {
    match r {
        Err(Error::NotAdmitted(a)) => a,
        other => panic!("expected not-admitted, got {other:?}"),
    }
}

#[test]
fn a_signed_out_devices_package_does_not_get_into_a_direct_chat() {
    let World {
        dir,
        mut alice,
        mut bob,
        bob2,
        mut signed_out,
        ..
    } = world();
    let answer = dir.claim("bob", vec![kp(&mut bob), kp(&mut signed_out)]);
    let started = alice.start_dm("bob", &answer, &None, NOW).unwrap();
    assert_eq!(started.added, vec![bob.device_ref()]);
    let held = &started.admissions[0].held;
    assert!(held.contains(&Held {
        device: Some(signed_out.device_ref()),
        why: HeldWhy::NotListed,
    }));
    assert!(held.contains(&Held {
        device: Some(bob2.device_ref()),
        why: HeldWhy::NoKeyPackage,
    }));
    let members = alice.members(&started.group_id).unwrap();
    assert!(!members.contains(&signed_out.device_ref()));

    // A package of only the signed-out device starts nothing and adds
    // nothing.
    let stale = dir.claim("bob", vec![kp(&mut signed_out)]);
    not_admitted(alice.start_dm("bob", &stale, &None, NOW));
    not_admitted(alice.add_devices(&started.group_id, &[("bob".into(), stale)], NOW));
    assert_eq!(alice.groups().len(), 1);
}

#[test]
fn another_accounts_package_does_not_get_into_a_group() {
    let World {
        dir,
        mut alice,
        mut bob,
        ..
    } = world();
    // Dave is an account Alice never saw: adding his package would pin him
    // at first sight.
    let mut elsewhere = Directory::new();
    let mut dave = account(&mut elsewhere, "dave");
    let only_dave = dir.claim("bob", vec![kp(&mut dave)]);
    let admissions =
        not_admitted(alice.create_group("Plans", &[("bob".into(), only_dave.clone())], &None, NOW));
    assert_eq!(whys(&admissions[0])[0], HeldWhy::OtherAccount);
    assert!(alice.trust().get("dave").is_none());
    assert!(alice.conversations().unwrap().is_empty());

    let both = dir.claim("bob", vec![kp(&mut bob), kp(&mut dave)]);
    let created = alice
        .create_group("Plans", &[("bob".into(), both)], &None, NOW)
        .unwrap();
    assert!(!created.members.iter().any(|m| m.account == "dave"));
    not_admitted(alice.add_devices(&created.group_id, &[("bob".into(), only_dave)], NOW));
    assert!(alice.trust().get("dave").is_none());
}

#[test]
fn an_older_device_list_adds_no_device() {
    let World {
        mut alice,
        mut bob,
        mut signed_out,
        older,
        ..
    } = world();
    let mut answer = older.unwrap();
    answer.key_packages = vec![kp(&mut bob), kp(&mut signed_out)];
    let answer = Some(answer);
    let a = alice.admit("bob", &answer, NOW).unwrap();
    assert_eq!(a.list, ListState::Refused(ListRefused::Older));
    assert!(a.devices.is_empty() && a.ready.is_empty() && a.work.is_empty());
    assert_eq!(
        whys(&a),
        vec![HeldWhy::ListNotChecked, HeldWhy::ListNotChecked]
    );
    not_admitted(alice.start_dm("bob", &answer, &None, NOW));
}

#[test]
fn another_accounts_list_vouches_neither_for_nor_against_an_accounts_devices() {
    let World {
        dir,
        mut alice,
        mut bob,
        mut carol,
        ..
    } = world();
    // A group Alice administers, with Bob in it.
    let created = alice
        .create_group(
            "Plans",
            &[("bob".into(), dir.claim("bob", vec![kp(&mut bob)]))],
            &None,
            NOW,
        )
        .unwrap();
    let g = created.group_id;
    // Carol's list checks, since Alice pinned Carol, but it is not Bob's.
    let mut foreign = dir.claim("bob", vec![kp(&mut bob)]).unwrap();
    foreign.device_list = dir.list("carol");
    let foreign = Some(foreign);
    let a = alice.admit("bob", &foreign, NOW + REMOVE_GRACE_MS).unwrap();
    assert_eq!(a.list, ListState::Refused(ListRefused::OtherAccount));
    assert!(a.ready.is_empty());
    assert!(a.work.is_empty(), "nothing of Bob's is removed");
    not_admitted(alice.add_devices(&g, &[("bob".into(), foreign)], NOW));
    assert_eq!(alice.members(&g).unwrap().len(), 2);

    // As this account's own list, it signs nothing.
    let mut own = dir.entry("carol").unwrap();
    own.device_list = dir.list("bob");
    assert_eq!(
        carol.next_device_list(&Some(own), NOW).unwrap(),
        ListStep::Held(ListRefused::OtherAccount)
    );
    // Nor does it get Carol's device into Bob's place.
    let carols = dir.claim("carol", vec![kp(&mut carol)]);
    not_admitted(alice.add_devices(&g, &[("bob".into(), carols)], NOW));
}

#[test]
fn a_withheld_or_unanswered_list_adds_no_device() {
    let World {
        dir,
        mut alice,
        mut bob,
        ..
    } = world();
    let mut withheld = dir.claim("bob", vec![kp(&mut bob)]).unwrap();
    withheld.device_list = None;
    let a = alice.admit("bob", &Some(withheld.clone()), NOW).unwrap();
    assert_eq!(a.list, ListState::Refused(ListRefused::Withheld));
    assert_eq!(whys(&a), vec![HeldWhy::ListNotChecked]);
    not_admitted(alice.start_dm("bob", &Some(withheld), &None, NOW));
    let a = alice.admit("bob", &None, NOW).unwrap();
    assert_eq!(a.list, ListState::Refused(ListRefused::Unanswered));
    not_admitted(alice.start_dm("bob", &None, &None, NOW));
}

/// An account no device of which published a list: nothing of it is
/// added, since the key directory alone is never enough, and a server
/// could always claim that at first contact.
#[test]
fn an_account_that_never_published_a_list_gets_nothing_added() {
    let mut dir = Directory::new();
    let mut alice = account(&mut dir, "alice");
    let mut erin = Device::create_account(MemoryStorage::new(), "erin").unwrap();
    dir.register(&erin);
    let answer = dir.claim("erin", vec![kp(&mut erin)]);
    let a = alice.admit("erin", &answer, NOW).unwrap();
    assert_eq!(a.list, ListState::NeverPublished);
    assert_eq!(whys(&a), vec![HeldWhy::ListNotChecked]);
    assert!(alice.trust().get("erin").is_none(), "nothing pinned");
    not_admitted(alice.start_dm("erin", &answer, &None, NOW));
    // Once Erin's device publishes one, she can be reached.
    dir.publish(&mut erin, NOW);
    let answer = dir.claim("erin", vec![kp(&mut erin)]);
    let started = alice.start_dm("erin", &answer, &None, NOW).unwrap();
    erin.join_dm(&started.welcome).unwrap();
}

#[test]
fn one_package_per_device_and_labels_never_matter() {
    let World {
        dir,
        mut alice,
        mut bob,
        mut bob2,
        ..
    } = world();
    let answer = dir.claim("bob", vec![kp(&mut bob2), kp(&mut bob2), kp(&mut bob)]);
    let a = alice.admit("bob", &answer, NOW).unwrap();
    let mut listed = vec![bob.device_id(), bob2.device_id()];
    listed.sort();
    assert_eq!(a.ready, listed);
    assert_eq!(
        a.held,
        vec![Held {
            device: Some(bob2.device_ref()),
            why: HeldWhy::Duplicate,
        }]
    );
    let started = alice.start_dm("bob", &answer, &None, NOW).unwrap();
    assert_eq!(started.added.len(), 2);
}

/// A device that was added to an account without a checked list never
/// signs the server's directory: a server could put a signed-out device in
/// it. It waits for the device that created the account, or signs only
/// itself once the person signed the rest out here.
#[test]
fn a_new_device_without_a_list_does_not_sign_the_directory() {
    let mut dir = Directory::new();
    let mut alice = Device::create_account(MemoryStorage::new(), "alice").unwrap();
    dir.register(&alice);
    let mut phone = Device::create_device(MemoryStorage::new(), "alice").unwrap();
    let cert = alice
        .certify_device(&phone.certificate_request().unwrap().to_bytes(), NOW)
        .unwrap();
    phone.install_certificate(&cert.to_bytes()).unwrap();
    dir.register(&phone);
    let wrap = alice.seal_passkey_wrap(b"credential", &[1; 32]).unwrap();
    let mut laptop = Device::create_from_passkey(
        MemoryStorage::new(),
        "alice",
        &wrap,
        &[1; 32],
        alice.identity_key().unwrap(),
    )
    .unwrap();
    dir.register(&laptop);
    assert_eq!(
        laptop.next_device_list(&dir.entry("alice"), NOW).unwrap(),
        ListStep::NotYet
    );
    // The device that created the account starts the list from the
    // directory, once.
    let ListStep::Publish { list, .. } = dir.publish(&mut alice, NOW) else {
        panic!()
    };
    assert_eq!(DeviceList::from_bytes(&list).unwrap().devices.len(), 3);
    // Without the creator, the laptop signs only itself once the person
    // signed the others out on it.
    let mut lone = Directory::new();
    lone.register(&laptop);
    lone.register(&phone);
    lone.register(&alice);
    laptop.sign_out(phone.device_id()).unwrap();
    laptop.sign_out(alice.device_id()).unwrap();
    let ListStep::Publish { list, .. } =
        laptop.next_device_list(&lone.entry("alice"), NOW).unwrap()
    else {
        panic!()
    };
    assert_eq!(
        DeviceList::from_bytes(&list).unwrap().devices,
        vec![laptop.device_id()]
    );
}

#[test]
fn a_directory_that_shows_a_signed_out_device_again_does_not_get_it_listed() {
    let World {
        mut dir,
        mut bob,
        signed_out,
        ..
    } = world();
    dir.register(&signed_out);
    assert_eq!(
        bob.next_device_list(&dir.entry("bob"), NOW).unwrap(),
        ListStep::Current
    );
    // Nor once the day it was certified is over.
    assert_eq!(
        bob.next_device_list(&dir.entry("bob"), NOW + CERTIFIED_KEEP_MS)
            .unwrap(),
        ListStep::Current
    );
}

#[test]
fn the_own_list_is_signed_only_on_top_of_the_newest_checked_one() {
    let World {
        dir,
        mut bob,
        older,
        ..
    } = world();
    let mut withheld = dir.entry("bob").unwrap();
    withheld.device_list = None;
    assert_eq!(
        bob.next_device_list(&Some(withheld), NOW).unwrap(),
        ListStep::Held(ListRefused::Withheld)
    );
    assert_eq!(
        bob.next_device_list(&older, NOW).unwrap(),
        ListStep::Held(ListRefused::Older)
    );
    assert_eq!(
        bob.next_device_list(&None, NOW).unwrap(),
        ListStep::Held(ListRefused::Unanswered)
    );
}

#[test]
fn a_device_the_newest_list_dropped_signs_nothing() {
    let mut dir = Directory::new();
    let mut alice = account(&mut dir, "alice");
    let wrap = alice.seal_passkey_wrap(b"credential", &[1; 32]).unwrap();
    let mut laptop = Device::create_from_passkey(
        MemoryStorage::new(),
        "alice",
        &wrap,
        &[1; 32],
        alice.identity_key().unwrap(),
    )
    .unwrap();
    laptop
        .anchor_device_list(alice.own_device_list().unwrap())
        .unwrap();
    dir.register(&laptop);
    dir.publish(&mut laptop, NOW);
    alice.next_device_list(&dir.entry("alice"), NOW).unwrap();
    // The person signs the laptop out on Alice's first device.
    alice.sign_out(laptop.device_id()).unwrap();
    dir.delete("alice", laptop.device_id());
    dir.publish(&mut alice, NOW);
    // The server shows it again; it does not sign itself back in.
    dir.register(&laptop);
    assert_eq!(
        laptop.next_device_list(&dir.entry("alice"), NOW).unwrap(),
        ListStep::SignedOut
    );
    assert!(alice.sign_out(alice.device_id()).is_err());
}

#[test]
fn removals_wait_for_the_accounts_own_devices() {
    let World {
        mut dir,
        mut alice,
        mut bob,
        mut bob2,
        mut carol,
        ..
    } = world();
    let people = [
        (
            "bob".into(),
            dir.claim("bob", vec![kp(&mut bob), kp(&mut bob2)]),
        ),
        ("carol".into(), dir.claim("carol", vec![kp(&mut carol)])),
    ];
    let created = alice.create_group("Plans", &people, &None, NOW).unwrap();
    let g = created.group_id;
    carol.join_group(&created.welcome).unwrap();
    bob.join_group(&created.welcome).unwrap();
    bob.sign_out(bob2.device_id()).unwrap();
    dir.delete("bob", bob2.device_id());
    dir.publish(&mut bob, NOW);
    let entry = dir.entry("bob");
    // Alice, the admin, waits ten minutes; Carol, a member, never acts.
    let soon = alice.admit("bob", &entry, NOW).unwrap();
    assert_eq!(soon.work[0].remove, vec![bob2.device_ref()]);
    assert!(!soon.work[0].remove_due);
    let late = alice.admit("bob", &entry, NOW + REMOVE_GRACE_MS).unwrap();
    assert!(late.work[0].remove_due);
    let member = carol.admit("bob", &entry, NOW + REMOVE_GRACE_MS).unwrap();
    assert_eq!(member.work[0].role, Role::Member);
    assert!(!member.work[0].remove_due);
    let removal = alice.remove_unlisted(&g, "bob").unwrap();
    assert!(!removal.commit.is_empty());
}

#[test]
fn an_identity_change_is_reported_with_both_keys() {
    let World { mut alice, bob, .. } = world();
    let mut elsewhere = Directory::new();
    let fresh = account(&mut elsewhere, "bob");
    let a = alice.admit("bob", &elsewhere.entry("bob"), NOW).unwrap();
    assert_eq!(a.list, ListState::Refused(ListRefused::IdentityChanged));
    assert_eq!(
        a.identity_change,
        Some(IdentityChange {
            account: "bob".into(),
            pinned: bob.identity_key().unwrap(),
            presented: fresh.identity_key().unwrap(),
        })
    );
    assert!(matches!(
        alice.start_dm("bob", &elsewhere.entry("bob"), &None, NOW),
        Err(Error::IdentityChanged { .. })
    ));
}

#[test]
fn format_4_keeps_the_devices_of_each_checked_list() {
    let World { alice, .. } = world();
    let saved = alice.export_state().to_vec();
    assert_eq!(saved[0], 4);
    let alice = Device::open(MemoryStorage::with_state(saved)).unwrap();
    assert_eq!(alice.trust().device_list("bob").unwrap().devices.len(), 2);
}

/// Alice approved a device and later signed it out (her list 3 drops it).
/// A device she adds afterwards with a passkey is shown list 2, which still
/// names the signed-out device, next to that device's certificate.
struct Replay {
    dir: Directory,
    laptop: Dev,
    stolen: Dev,
    /// Alice's directory as it was before the sign-out, with the laptop.
    replayed: Fetched,
    /// Alice's newest list, as her account record or approval carries it.
    anchor: Vec<u8>,
    wrap: Vec<u8>,
    identity_key: [u8; 32],
}

fn passkey_device(wrap: &[u8], identity_key: [u8; 32]) -> Dev {
    Device::create_from_passkey(MemoryStorage::new(), "alice", wrap, &[1; 32], identity_key)
        .unwrap()
}

fn replay() -> Replay {
    let mut dir = Directory::new();
    let mut alice = account(&mut dir, "alice");
    let stolen = further(&mut dir, &mut alice);
    let older = dir.entry("alice");
    alice.sign_out(stolen.device_id()).unwrap();
    dir.delete("alice", stolen.device_id());
    let ListStep::Publish { counter, .. } = dir.publish(&mut alice, NOW) else {
        panic!()
    };
    assert_eq!(counter, 3);
    let wrap = alice.seal_passkey_wrap(b"credential", &[1; 32]).unwrap();
    let identity_key = alice.identity_key().unwrap();
    let laptop = passkey_device(&wrap, identity_key);
    let mut shown = older.unwrap();
    shown
        .certificates
        .push(laptop.certificate().unwrap().to_bytes());
    let anchor = alice.own_device_list().unwrap().to_vec();
    Replay {
        dir,
        laptop,
        stolen,
        replayed: Some(shown),
        anchor,
        wrap,
        identity_key,
    }
}

/// The review's reproduction: before the anchor, the laptop signed list 2
/// with itself at counter 3, and so got the signed-out device back into
/// Alice's list and, through its own-account work, into her conversations.
#[test]
fn a_replayed_older_own_list_does_not_relist_a_signed_out_device() {
    let Replay {
        mut laptop,
        stolen,
        replayed,
        anchor,
        ..
    } = replay();
    // The account record carried Alice's newest list; the laptop starts
    // from it, and the replay is older.
    laptop.anchor_device_list(&anchor).unwrap();
    assert_eq!(
        laptop.next_device_list(&replayed, NOW).unwrap(),
        ListStep::Held(ListRefused::Older)
    );
    let own = laptop.admit("alice", &replayed, NOW).unwrap();
    assert_eq!(own.list, ListState::Refused(ListRefused::Older));
    assert!(own.work.is_empty());
    assert!(!own.devices.contains(&stolen.device_id()));
}

/// Without an anchor, an added device takes no own list that leaves it out,
/// so a client that forgets to anchor is not open to the replay either.
#[test]
fn an_added_device_without_an_anchor_takes_only_a_list_that_names_it() {
    let Replay {
        mut dir,
        mut laptop,
        replayed,
        anchor,
        ..
    } = replay();
    assert_eq!(
        laptop.next_device_list(&replayed, NOW).unwrap(),
        ListStep::Held(ListRefused::Unanchored)
    );
    assert_eq!(
        laptop.admit("alice", &replayed, NOW).unwrap().list,
        ListState::Refused(ListRefused::Unanchored)
    );
    // A list that names the laptop was signed after it existed: it is taken.
    laptop.anchor_device_list(&anchor).unwrap();
    dir.register(&laptop);
    let ListStep::Publish { list, counter } = dir.publish(&mut laptop, NOW) else {
        panic!()
    };
    assert_eq!(counter, 4);
    let signed = DeviceList::from_bytes(&list).unwrap();
    assert!(signed.devices.contains(&laptop.device_id()));
    let mut fresh = Device::create_device(MemoryStorage::new(), "alice").unwrap();
    let cert = laptop
        .certify_device(&fresh.certificate_request().unwrap().to_bytes(), NOW)
        .unwrap();
    fresh.install_certificate(&cert.to_bytes()).unwrap();
    dir.register(&fresh);
    dir.publish(&mut laptop, NOW);
    let named = fresh.admit("alice", &dir.entry("alice"), NOW).unwrap();
    assert!(matches!(named.list, ListState::Checked { counter: 5 }));
}

#[test]
fn an_anchor_must_be_this_accounts_list_under_its_key() {
    let Replay {
        mut laptop,
        replayed,
        anchor,
        wrap,
        identity_key,
        ..
    } = replay();
    let mut dir = Directory::new();
    account(&mut dir, "bob");
    assert!(matches!(
        laptop.anchor_device_list(&dir.list("bob").unwrap()),
        Err(Error::Membership(_))
    ));
    let mut elsewhere = Directory::new();
    account(&mut elsewhere, "alice");
    assert!(matches!(
        laptop.anchor_device_list(&elsewhere.list("alice").unwrap()),
        Err(Error::IdentityChanged { .. })
    ));
    assert!(laptop.anchor_device_list(b"not a list").is_err());
    laptop.anchor_device_list(&anchor).unwrap();
    // The same list again is fine; an older one changes nothing.
    laptop.anchor_device_list(&anchor).unwrap();
    let older = replayed.as_ref().unwrap().device_list.clone().unwrap();
    laptop.anchor_device_list(&older).unwrap();
    assert_eq!(laptop.own_device_list(), Some(&anchor[..]));
    assert_eq!(laptop.trust().device_list("alice").unwrap().counter, 3);
    // A second device anchored at list 2 signs another list 3, which
    // conflicts with the one the laptop holds.
    let mut other = passkey_device(&wrap, identity_key);
    other.anchor_device_list(&older).unwrap();
    let mut shown = replayed.clone().unwrap();
    shown
        .certificates
        .push(other.certificate().unwrap().to_bytes());
    let ListStep::Publish { list, counter } = other.next_device_list(&Some(shown), NOW).unwrap()
    else {
        panic!()
    };
    assert_eq!(counter, 3);
    assert!(matches!(
        laptop.anchor_device_list(&list),
        Err(Error::Membership(_))
    ));
    assert_eq!(laptop.own_device_list(), Some(&anchor[..]));
}

/// A code approval hands the approver's list over with the certificate.
#[test]
fn a_code_approved_device_starts_from_its_approvers_list() {
    let Replay { replayed, .. } = replay();
    let mut dir = Directory::new();
    let mut alice = account(&mut dir, "alice");
    let mut phone = Device::create_device(MemoryStorage::new(), "alice").unwrap();
    let request = phone.certificate_request().unwrap().to_bytes();
    let cert = alice.certify_device(&request, NOW).unwrap();
    let sealed = alice.seal_identity_for(&request).unwrap();
    phone.install_certificate(&cert.to_bytes()).unwrap();
    phone.install_identity(&sealed).unwrap();
    phone
        .anchor_device_list(alice.own_device_list().unwrap())
        .unwrap();
    assert_eq!(
        phone.trust().device_list("alice").unwrap().counter,
        1,
        "the approver's list is recorded as checked"
    );
    // An answer under another identity of the account is refused.
    assert!(matches!(
        phone.admit("alice", &replayed, NOW),
        Ok(Admission {
            list: ListState::Refused(_),
            ..
        })
    ));
}

/// A device that created the account reads its directory once: until it
/// sees its first list back, it signs the same devices again, not whatever
/// the directory shows by then.
#[test]
fn the_creating_device_reads_its_directory_once() {
    let mut dir = Directory::new();
    let mut alice = Device::create_account(MemoryStorage::new(), "alice").unwrap();
    dir.register(&alice);
    let ListStep::Publish { list: first, .. } =
        alice.next_device_list(&dir.entry("alice"), NOW).unwrap()
    else {
        panic!()
    };
    // The upload is lost; the directory now shows another valid device.
    let wrap = alice.seal_passkey_wrap(b"credential", &[1; 32]).unwrap();
    let mut laptop = Device::create_from_passkey(
        MemoryStorage::new(),
        "alice",
        &wrap,
        &[1; 32],
        alice.identity_key().unwrap(),
    )
    .unwrap();
    let mut ghost = Device::create_device(MemoryStorage::new(), "alice").unwrap();
    let cert = laptop
        .certify_device(&ghost.certificate_request().unwrap().to_bytes(), NOW)
        .unwrap();
    ghost.install_certificate(&cert.to_bytes()).unwrap();
    dir.register(&ghost);
    let ListStep::Publish { list: again, .. } =
        alice.next_device_list(&dir.entry("alice"), NOW).unwrap()
    else {
        panic!()
    };
    assert_eq!(again, first);
    assert_eq!(
        DeviceList::from_bytes(&again).unwrap().devices,
        vec![alice.device_id()]
    );
}

/// The person signs a device out here, and the server ignores the delete
/// and keeps showing it: the next list leaves it out all the same.
#[test]
fn a_device_signed_out_here_leaves_the_list_though_the_server_shows_it() {
    let World {
        mut dir,
        mut bob,
        bob2,
        ..
    } = world();
    bob.sign_out(bob2.device_id()).unwrap();
    let ListStep::Publish { list, .. } = dir.publish(&mut bob, NOW) else {
        panic!()
    };
    assert_eq!(
        DeviceList::from_bytes(&list).unwrap().devices,
        vec![bob.device_id()]
    );
}

/// What the anchor cannot do: a device made from a passkey has opened no
/// record yet, so a server that serves an account record from before the
/// sign-out hands it an older anchor, and the signed-out device is listed
/// again (`docs/wire.md` 3.3, 12.6). Only a code approval, from a live
/// device, gives a fresh anchor. This pins the residual.
#[test]
fn an_older_account_record_gives_an_older_anchor() {
    let Replay {
        mut laptop,
        stolen,
        replayed,
        ..
    } = replay();
    let older = replayed.as_ref().unwrap().device_list.clone().unwrap();
    laptop.anchor_device_list(&older).unwrap();
    let ListStep::Publish { list, .. } = laptop.next_device_list(&replayed, NOW).unwrap() else {
        panic!()
    };
    assert!(
        DeviceList::from_bytes(&list)
            .unwrap()
            .devices
            .contains(&stolen.device_id())
    );
}

/// The account record carries the list: the core stamps it in when it
/// seals a record and anchors it when it opens one, so a device added with
/// a passkey, with no other device left, still joins its own list.
#[test]
fn a_passkey_device_anchors_the_list_its_account_record_carries() {
    let mut dir = Directory::new();
    let alice = account(&mut dir, "alice");
    let record = alice.seal_account_record(r#"{"verified":[]}"#).unwrap();
    let wrap = alice.seal_passkey_wrap(b"credential", &[1; 32]).unwrap();
    let mut laptop = passkey_device(&wrap, alice.identity_key().unwrap());
    drop(alice);
    let opened = laptop.open_account_record(&record).unwrap();
    assert!(!opened.list_stale);
    assert!(opened.json.contains("\"verified\":[]"));
    assert_eq!(laptop.own_device_list(), dir.list("alice").as_deref());
    dir.register(&laptop);
    let ListStep::Publish { list, counter } = dir.publish(&mut laptop, NOW) else {
        panic!("the laptop signs itself in")
    };
    assert_eq!(counter, 2);
    assert!(
        DeviceList::from_bytes(&list)
            .unwrap()
            .devices
            .contains(&laptop.device_id())
    );
}

/// A record written before a device checked its list, or by an earlier
/// core, has no list: opening it says to write it again, and the next
/// record carries the list.
#[test]
fn a_record_without_the_list_is_marked_stale_and_sealed_with_it() {
    let mut dir = Directory::new();
    let mut alice = Device::create_account(MemoryStorage::new(), "alice").unwrap();
    let bare = alice.seal_account_record("{}").unwrap();
    dir.register(&alice);
    dir.publish(&mut alice, NOW);
    let opened = alice.open_account_record(&bare).unwrap();
    assert!(opened.list_stale);
    assert_eq!(opened.json, "{}");
    let fresh = alice.seal_account_record(&opened.json).unwrap();
    let again = alice.open_account_record(&fresh).unwrap();
    assert!(!again.list_stale);
    assert!(again.json.contains("deviceList"));
}

/// A record whose list is not this account's under its key is refused.
#[test]
fn a_record_with_a_foreign_list_is_refused() {
    let mut dir = Directory::new();
    // A sealer with no list of its own keeps the field the JSON carries.
    let alice = Device::create_account(MemoryStorage::new(), "alice").unwrap();
    let bob = account(&mut dir, "bob");
    let bobs = base64_of(&dir.list("bob").unwrap());
    drop(bob);
    let record = alice
        .seal_account_record(&format!(r#"{{"deviceList":"{bobs}"}}"#))
        .unwrap();
    let wrap = alice.seal_passkey_wrap(b"credential", &[1; 32]).unwrap();
    let mut laptop = passkey_device(&wrap, alice.identity_key().unwrap());
    assert!(laptop.open_account_record(&record).is_err());
    assert_eq!(laptop.own_device_list(), None);
}

fn base64_of(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = u32::from(b[0]) << 16 | u32::from(b[1]) << 8 | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

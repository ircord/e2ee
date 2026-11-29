//! Which devices may join a conversation, and this account's own device
//! list (`docs/wire.md` 3.3 and 7.4.5).
//!
//! What a server returns about an account goes in as it arrived
//! ([`AccountAnswer`]). No call here takes a device, a device list or a key
//! package that the client picked out of a server's answer: every decision
//! about which devices may be added, removed or signed is made here, from
//! the answer and what this device pinned and checked before.
//!
//! None of this changes which commits a device accepts
//! (`check_group_commit`, `check_dm_commit`): admission decides only what
//! this device builds, so it may use its pins, its lists and its clock.

use super::groups::{admins_present, check_tree};
use super::*;
use crate::group::Admin;

/// How long another account's member waits before adding a device that
/// the account's own devices did not add (`docs/wire.md` 7.4.5).
pub const ADD_GRACE_MS: u64 = 60_000;

/// How long another account's member waits before removing a device that
/// the account's newest list dropped and its own devices did not remove.
pub const REMOVE_GRACE_MS: u64 = 10 * 60_000;

/// How long a device keeps a device it certified in the lists it signs,
/// while no list names that device yet.
pub const CERTIFIED_KEEP_MS: u64 = 24 * 60 * 60_000;

/// What a server returned about one account: a key directory entry or a
/// key package claim. Nothing in it is trusted, and the server's device
/// labels are not passed at all: each device is the one its own
/// certificate names.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccountAnswer {
    /// The identity key the directory publishes for the account.
    pub identity_key: Option<Vec<u8>>,
    /// The account's signed device list (3.3), when the answer carried one.
    pub device_list: Option<Vec<u8>>,
    /// Claimed key packages, in any order.
    pub key_packages: Vec<Vec<u8>>,
    /// This account only: the device certificates its directory shows, for
    /// `next_device_list`.
    pub certificates: Vec<Vec<u8>>,
}

/// A server's answer about an account, or `None` when it did not answer.
pub type Fetched = Option<AccountAnswer>;

/// Why an account's device list was not taken. Nothing of the account is
/// added, removed or signed until a list checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ListRefused {
    /// The server did not answer.
    Unanswered,
    /// No list, though this device checked one for the account before.
    Withheld,
    /// A lower counter than the list this device checked.
    Older,
    /// The counter of the list this device checked, with other contents.
    Conflicting,
    /// A valid list of another account.
    OtherAccount,
    /// A malformed list or identity key, a signature that does not verify,
    /// or keys in the answer that disagree for an account not pinned yet.
    Invalid,
    /// Signed by, or presenting, another identity key than the pinned one.
    IdentityChanged,
    /// This account's own list, on a device that was added to the account
    /// and has recorded none: not the list its approver handed over
    /// (`anchor_device_list`), and not naming this device, so it may be an
    /// older list the server replays.
    Unanchored,
}

impl ListRefused {
    /// The reason as a short stable name, as the wasm build reports it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unanswered => "unanswered",
            Self::Withheld => "withheld",
            Self::Older => "older",
            Self::Conflicting => "conflicting",
            Self::OtherAccount => "other-account",
            Self::Invalid => "invalid",
            Self::IdentityChanged => "identity-changed",
            Self::Unanchored => "unanchored",
        }
    }
}

/// The state of an account's device list after an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListState {
    /// The answer's list checked and is the newest this device knows.
    Checked { counter: u64 },
    /// No list, and this device never checked one for the account. Nothing
    /// of the account is added: the key directory alone is never enough.
    NeverPublished,
    /// The answer's list was not taken.
    Refused(ListRefused),
}

/// Why a device, or a key package, was held back.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HeldWhy {
    /// The account's list did not check (see [`Admission::list`]).
    ListNotChecked,
    /// The package's device is of the account but not on its list.
    NotListed,
    /// The package's certificate names another account.
    OtherAccount,
    /// The package does not parse, fails the leaf check, or, for a group,
    /// is not valid at any time.
    Invalid,
    /// The package's certificate is under another identity key.
    IdentityChanged,
    /// The package predates groups (7.1): its device needs an update.
    NeedsUpdate,
    /// A listed device that no supplied package is for.
    NoKeyPackage,
    /// A second package for one device.
    Duplicate,
}

impl HeldWhy {
    /// The reason as a short stable name, as the wasm build reports it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ListNotChecked => "list-not-checked",
            Self::NotListed => "not-listed",
            Self::OtherAccount => "other-account",
            Self::Invalid => "invalid",
            Self::IdentityChanged => "identity-changed",
            Self::NeedsUpdate => "needs-update",
            Self::NoKeyPackage => "no-key-package",
            Self::Duplicate => "duplicate",
        }
    }
}

/// A device, or a key package, held back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Held {
    /// The device as its certificate names it; `None` for a package whose
    /// certificate could not be read.
    pub device: Option<DeviceRef>,
    pub why: HeldWhy,
}

/// What this device may do about an account in one of its conversations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// The account is this device's own: it acts at once.
    Own,
    /// The other person of a direct message.
    Peer,
    /// An admin of a group.
    Admin,
    /// A member who may neither add nor remove the account's devices.
    Member,
}

/// One conversation where an account's devices differ from its list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Work {
    pub group_id: GroupIdBytes,
    /// Listed devices the conversation lacks.
    pub add: Vec<DeviceId>,
    /// Members the list no longer names.
    pub remove: Vec<DeviceRef>,
    pub role: Role,
    /// Whether this device adds now: at once for its own account, after
    /// [`ADD_GRACE_MS`] for a peer or an admin, never for a member.
    pub add_due: bool,
    /// Whether this device removes now: at once for its own account, after
    /// [`REMOVE_GRACE_MS`] for a peer or an admin, never for a member.
    pub remove_due: bool,
}

/// The one decision about an account's devices, from a server's answer
/// (`Device::admit`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Admission {
    pub account: String,
    pub list: ListState,
    /// The identity key the answer presented against the pin, when `list`
    /// is `Refused(IdentityChanged)`.
    pub identity_change: Option<IdentityChange>,
    /// The account's current devices, as its checked list names them:
    /// exactly those that may be in a conversation. Empty unless `list` is
    /// `Checked`.
    pub devices: Vec<DeviceId>,
    /// Of those, the ones a supplied key package is for, this device
    /// excepted.
    pub ready: Vec<DeviceId>,
    /// Everything held back, each with its reason.
    pub held: Vec<Held>,
    /// `admit` only: per conversation of this device, what to add and
    /// remove. The adding calls leave it empty.
    pub work: Vec<Work>,
}

/// Devices added to a conversation.
#[derive(Clone, Debug)]
pub struct Added {
    pub commit: Commit,
    /// The devices the commit adds, as their certificates name them: the
    /// Welcome goes to these.
    pub added: Vec<DeviceRef>,
    /// One per answer, in the order given.
    pub admissions: Vec<Admission>,
}

/// What to do about this account's own device list (`next_device_list`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ListStep {
    /// Upload this list. If the server refuses the counter, read the
    /// account again and call `next_device_list` again.
    Publish { list: Vec<u8>, counter: u64 },
    /// The newest list already says it.
    Current,
    /// A list named this device and the newest does not: the person signed
    /// it out on another device. It signs nothing.
    SignedOut,
    /// The answer's list was not taken: sign nothing.
    Held(ListRefused),
    /// Nothing to sign yet: this device holds no identity key, has no
    /// certificate, does not appear in its directory yet, or was added and
    /// waits for the device that created the account to start the list.
    NotYet,
}

/// A gap that `admit` reports in a conversation: the group, the account,
/// the device, and whether it is a removal.
pub(super) type Gap = (Vec<u8>, String, DeviceId, bool);

/// An answer's identity key and list, checked against this device's pins
/// and lists.
struct ListCheck {
    state: ListState,
    identity_change: Option<IdentityChange>,
    /// The account's identity key: the pin, or at first contact the key
    /// the answer presents.
    key: Option<[u8; 32]>,
    /// The account is not pinned yet. It is pinned when its list is
    /// recorded.
    first_contact: bool,
    /// The list, when `state` is `Checked`.
    list: Option<DeviceList>,
}

type Ready = Vec<(KeyPackage, DeviceCertificate)>;

fn identity_changed(c: &IdentityChange) -> Error {
    Error::IdentityChanged {
        account: c.account.clone(),
        pinned: c.pinned,
        presented: c.presented,
    }
}

impl<S: Storage> Device<S> {
    /// Decides which devices of `account` may be in this device's
    /// conversations, from what a server returned about it (`docs/wire.md`
    /// 7.4.5). Records a list that checks, and pins the account's identity
    /// key at first contact with it. `work` lists, per conversation, the
    /// listed devices to add and the members the list dropped, and whether
    /// this device acts now; `now_ms` only times that, and the client calls
    /// `add_devices` or `remove_unlisted` for each due item.
    pub fn admit(&mut self, account: &str, answer: &Fetched, now_ms: u64) -> Result<Admission> {
        self.transact(|d| Ok(d.admission(account, answer, false, true, now_ms)?.0))
    }

    /// Starts a direct message with `peer` from the server's answers about
    /// the peer and about this account. Adds every device of either that
    /// `admit` lets in; fails with [`Error::NotAdmitted`] when no device of
    /// the peer may be added, and with [`Error::IdentityChanged`] when the
    /// peer presents another identity key. The device merges the commit at
    /// once; if the group log rejects the new group, call `forget_group`.
    pub fn start_dm(
        &mut self,
        peer: &str,
        theirs: &Fetched,
        own: &Fetched,
        now_ms: u64,
    ) -> Result<DmStarted> {
        validate_account(peer)?;
        if peer == self.state.account {
            return Err(Error::Membership(
                "a direct message needs another account".into(),
            ));
        }
        self.transact(|d| {
            let (peer_admission, mut ready) = d.admission(peer, theirs, false, false, now_ms)?;
            if let Some(c) = &peer_admission.identity_change {
                return Err(identity_changed(c));
            }
            if ready.is_empty() {
                return Err(Error::NotAdmitted(vec![peer_admission]));
            }
            let account = d.state.account.clone();
            let (own_admission, own_ready) = d.admission(&account, own, false, false, now_ms)?;
            ready.extend(own_ready);
            let (kps, added) = split(ready);
            let group_id = crate::codec::random::<GROUP_ID_LEN>()?.to_vec();
            let credential = d.credential()?;
            let mut group = MlsGroup::new_with_group_id(
                &d.provider,
                &d.key,
                &create_config(MAX_PAST_EPOCHS).build(),
                GroupId::from_slice(&group_id),
                credential,
            )
            .map_err(mls)?;
            let (commit, welcome, group_info) =
                group.add_members(&d.provider, &d.key, &kps).map_err(mls)?;
            group.merge_pending_commit(&d.provider).map_err(mls)?;
            d.state.groups.insert(
                group_id.clone(),
                GroupMeta::new(GroupKind::Dm {
                    peer: peer.to_owned(),
                }),
            );
            Ok(DmStarted {
                group_id: GroupIdBytes(group_id),
                peer: peer.to_owned(),
                commit: ser("commit", &commit)?,
                welcome: ser("welcome", &welcome)?,
                group_info: group_info
                    .map(|gi| ser("group info", &MlsMessageOut::from(gi)))
                    .transpose()?,
                added,
                admissions: vec![peer_admission, own_admission],
            })
        })
    }

    /// Starts a group titled `title` with the people picked, from the
    /// server's answer about each, and about this account. Adds every
    /// device `admit` lets in, of key packages that support groups; a
    /// person with nothing ready is left out and reported in
    /// `admissions`. Fails with [`Error::NotAdmitted`] when no other
    /// account has a device ready, and with [`Error::IdentityChanged`] when
    /// a person presents another identity key than the pinned one. The
    /// device merges the commit at once and becomes the group's creator.
    pub fn create_group(
        &mut self,
        title: &str,
        people: &[(String, Fetched)],
        own: &Fetched,
        now_ms: u64,
    ) -> Result<GroupCreated> {
        let own_cert = self.own_certificate()?.clone();
        let settings = GroupSettings::new(
            title,
            Admin {
                account: own_cert.account.clone(),
                identity_key: own_cert.identity_key,
            },
        )?;
        self.check_answer_accounts(people, true)?;
        self.transact(|d| {
            let mut admissions = Vec::new();
            let mut ready = Vec::new();
            for (account, answer) in people {
                let (admission, r) = d.admission(account, answer, true, false, now_ms)?;
                if let Some(c) = &admission.identity_change {
                    return Err(identity_changed(c));
                }
                ready.extend(r);
                admissions.push(admission);
            }
            if ready.is_empty() {
                return Err(Error::NotAdmitted(admissions));
            }
            let (own_admission, own_ready) =
                d.admission(&own_cert.account, own, true, false, now_ms)?;
            ready.extend(own_ready);
            admissions.push(own_admission);
            check_tree(core::iter::once(&own_cert).chain(ready.iter().map(|(_, c)| c)))?;
            let (kps, added) = split(ready);
            let group_id = crate::codec::random::<GROUP_ID_LEN>()?.to_vec();
            let config = create_config(GROUP_PAST_EPOCHS)
                .with_group_context_extensions(group_extensions(&settings)?)
                .build();
            let mut group = MlsGroup::new_with_group_id(
                &d.provider,
                &d.key,
                &config,
                GroupId::from_slice(&group_id),
                d.credential()?,
            )
            .map_err(mls)?;
            let (commit, welcome, _) = group.add_members(&d.provider, &d.key, &kps).map_err(mls)?;
            group.merge_pending_commit(&d.provider).map_err(mls)?;
            d.state
                .groups
                .insert(group_id.clone(), GroupMeta::new(GroupKind::Group));
            let mut members = added.clone();
            members.push(DeviceRef::from(&own_cert));
            members.sort();
            Ok(GroupCreated {
                group_id: GroupIdBytes(group_id),
                settings: settings.clone(),
                members,
                commit: ser("commit", &commit)?,
                welcome: ser("welcome", &welcome)?,
                added,
                admissions,
            })
        })
    }

    /// Adds devices to a conversation from the server's answers about the
    /// accounts they belong to: people the person adds, a listed device the
    /// conversation lacks (`admit`'s `work`), this account's devices
    /// missing after an invitation, or a device just approved. Adds every
    /// device `admit` lets in that the conversation lacks. In a DM only the
    /// peer's and this account's devices; in a group, devices of another
    /// account need an admin (`docs/wire.md` 7.4.3). Fails with
    /// [`Error::NotAdmitted`] when there is nothing to add.
    pub fn add_devices(
        &mut self,
        group_id: &GroupIdBytes,
        answers: &[(String, Fetched)],
        now_ms: u64,
    ) -> Result<Added> {
        let peer = self.meta(group_id)?.peer().map(str::to_owned);
        self.check_answer_accounts(answers, false)?;
        if let Some(peer) = &peer
            && let Some((account, _)) = answers
                .iter()
                .find(|(a, _)| a != peer && *a != self.state.account)
        {
            return Err(Error::Membership(format!(
                "{account} is not part of this conversation"
            )));
        }
        self.transact(|d| {
            let mut group = d.load_group(group_id)?;
            let present: BTreeSet<DeviceRef> = d
                .member_certificates(&group)?
                .iter()
                .map(|(_, c)| DeviceRef::from(c))
                .collect();
            let mut admissions = Vec::new();
            let mut ready = Vec::new();
            for (account, answer) in answers {
                let (admission, r) = d.admission(account, answer, peer.is_none(), false, now_ms)?;
                if let Some(c) = &admission.identity_change {
                    return Err(identity_changed(c));
                }
                ready.extend(
                    r.into_iter()
                        .filter(|(_, c)| !present.contains(&DeviceRef::from(c))),
                );
                admissions.push(admission);
            }
            if ready.is_empty() {
                return Err(Error::NotAdmitted(admissions));
            }
            let (kps, added) = split(ready);
            let epoch = group.epoch().as_u64();
            let (commit, welcome, group_info) =
                group.add_members(&d.provider, &d.key, &kps).map_err(mls)?;
            d.check_own_commit(group_id, &group)?;
            let commit = Self::commit_out(group_id, epoch, &commit, Some(welcome), group_info)?;
            d.hold_pending(group_id, &commit)?;
            Ok(Added {
                commit,
                added,
                admissions,
            })
        })
    }

    /// Lets a person who started fresh back into a group: one commit that
    /// removes every device of `account` and adds the devices `admit` lets
    /// in from the server's answer. Needs an admin. An admin who had pinned
    /// the old identity acknowledges the change first
    /// (`accept_identity_change`); until then this fails with
    /// [`Error::IdentityChanged`].
    pub fn let_back_in(
        &mut self,
        group_id: &GroupIdBytes,
        account: &str,
        answer: &Fetched,
        now_ms: u64,
    ) -> Result<Added> {
        if account == self.state.account {
            return Err(Error::State(
                "this account's devices follow its list: use add_devices and remove_unlisted",
            ));
        }
        if self.meta(group_id)?.kind != GroupKind::Group {
            return Err(Error::State("only groups let people back in"));
        }
        self.transact(|d| {
            let (admission, ready) = d.admission(account, answer, true, false, now_ms)?;
            if let Some(c) = &admission.identity_change {
                return Err(identity_changed(c));
            }
            if ready.is_empty() {
                return Err(Error::NotAdmitted(vec![admission]));
            }
            let (kps, added) = split(ready);
            let mut group = d.load_group(group_id)?;
            let leaves: Vec<LeafNodeIndex> = d
                .member_certificates(&group)?
                .into_iter()
                .filter(|(_, c)| c.account == account)
                .map(|(i, _)| i)
                .collect();
            let epoch = group.epoch().as_u64();
            let bundle = group
                .commit_builder()
                .propose_removals(leaves)
                .propose_adds(kps)
                .load_psks(d.provider.storage())
                .map_err(mls)?
                .build(d.provider.rand(), d.provider.crypto(), &d.key, |_| true)
                .map_err(mls)?
                .stage_commit(&d.provider)
                .map_err(mls)?;
            let (commit, welcome, group_info) = bundle.into_contents();
            let welcome = welcome.map(|w| MlsMessageOut::from_welcome(w, ProtocolVersion::Mls10));
            d.check_own_commit(group_id, &group)?;
            let commit = Self::commit_out(group_id, epoch, &commit, welcome, group_info)?;
            d.hold_pending(group_id, &commit)?;
            Ok(Added {
                commit,
                added,
                admissions: vec![admission],
            })
        })
    }

    /// Removes from a conversation the devices of `account` that the
    /// newest list this device checked no longer names: a device signed
    /// out. Takes no server input. In a group, another account's devices
    /// need an admin. Fails when no list of the account is recorded, or
    /// when every one of its devices there is listed.
    pub fn remove_unlisted(&mut self, group_id: &GroupIdBytes, account: &str) -> Result<Commit> {
        let seen = self
            .state
            .trust
            .device_list(account)
            .ok_or(Error::State("no device list of that account is recorded"))?;
        if seen.devices.is_empty() {
            return Err(Error::State(
                "that account's device list was recorded by an older version: admit it again first",
            ));
        }
        let key = if account == self.state.account {
            self.own_certificate()?.identity_key
        } else {
            self.state
                .trust
                .get(account)
                .ok_or(Error::State("no identity is pinned for that account"))?
                .identity_key
        };
        let me = self.device_ref();
        let group = self.load_group(group_id)?;
        let targets: Vec<DeviceRef> = self
            .member_certificates(&group)?
            .iter()
            .filter(|(_, c)| {
                c.account == account
                    && c.identity_key == key
                    && !seen.devices.contains(&c.device_id)
            })
            .map(|(_, c)| DeviceRef::from(c))
            .filter(|r| *r != me)
            .collect();
        if targets.is_empty() {
            return Err(Error::Membership(
                "every device of that account in the conversation is on its list".into(),
            ));
        }
        self.remove_devices(group_id, &targets)
    }

    /// What to do about this account's device list, from the server's
    /// answer about this account (its directory: the newest list and the
    /// certificates it shows). Needs the identity key. The next list
    /// starts from the newest checked list, adds this device when no list
    /// named it yet and the devices this device certified in the last day,
    /// and drops the devices the person signed out here and those the
    /// directory no longer shows: the directory only ever shrinks the list
    /// (`docs/wire.md` 3.3). Without a checked list, the device that
    /// created the account starts one from the directory. Records the
    /// answer's list when it checks; signing records nothing, so call again
    /// with the server's newest list once it accepted this one.
    pub fn next_device_list(&mut self, own: &Fetched, now_ms: u64) -> Result<ListStep> {
        if self.identity.is_none() || self.certificate.is_none() {
            return Ok(ListStep::NotYet);
        }
        let account = self.state.account.clone();
        self.transact(|d| {
            let check = d.check_list(&account, own)?;
            let listed = match (&check.state, &check.list) {
                (ListState::Refused(r), _) => return Ok(ListStep::Held(*r)),
                (ListState::Checked { .. }, Some(list)) => Some(list.devices.clone()),
                _ => None,
            };
            let was_listed = d.state.own.listed;
            d.record(&account, &check);
            let me = d.state.device_id;
            let key = d.own_certificate()?.identity_key;
            let shown: BTreeSet<DeviceId> = own
                .iter()
                .flat_map(|a| &a.certificates)
                .filter_map(|c| DeviceCertificate::from_bytes(c).ok())
                .filter(|c| c.account == account && c.identity_key == key)
                .map(|c| c.device_id)
                .collect();
            let mine = &mut d.state.own;
            mine.certified
                .retain(|(_, at)| now_ms.saturating_sub(*at) < CERTIFIED_KEEP_MS);
            let certified: BTreeSet<DeviceId> = mine.certified.iter().map(|(id, _)| *id).collect();
            let signed_out: BTreeSet<DeviceId> = mine.signed_out.iter().copied().collect();
            let base: BTreeSet<DeviceId> = match &listed {
                Some(list) if !list.contains(&me) && was_listed => return Ok(ListStep::SignedOut),
                Some(list) => list.iter().copied().chain([me]).collect(),
                // Once only: after signing its first list, it signs the same
                // devices again until it sees one back.
                None if mine.created => match &mine.pending {
                    Some(pending) => pending.iter().copied().collect(),
                    None => shown.clone(),
                },
                // An added device without a list waits while the directory
                // shows a device it would drop: the device that created the
                // account starts the list, or the person signs that device
                // out here.
                None if shown
                    .iter()
                    .any(|id| *id != me && !certified.contains(id) && !signed_out.contains(id)) =>
                {
                    return Ok(ListStep::NotYet);
                }
                None => [me].into(),
            };
            if !shown.contains(&me) {
                return Ok(ListStep::NotYet);
            }
            let next: Vec<DeviceId> = base
                .union(&certified)
                .filter(|id| shown.contains(id) && !signed_out.contains(id))
                .copied()
                .collect();
            if listed.as_ref() == Some(&next) {
                return Ok(ListStep::Current);
            }
            let counter = d
                .state
                .trust
                .device_list(&account)
                .map_or(1, |l| l.counter + 1);
            let identity = d.held_identity()?;
            let list = DeviceList::sign(identity, &account, counter, &next)?;
            d.state.own.pending = Some(next);
            Ok(ListStep::Publish {
                list: list.to_bytes(),
                counter,
            })
        })
    }

    /// The newest list of this account that this device checked, as it
    /// arrived. An approver hands it to the device it approves (the code
    /// handover's `deviceList`, `docs/wire.md` 3.2.1), and a device that
    /// holds the identity key puts it in the account record (12.4), so that
    /// a device added later starts from it (`anchor_device_list`). `None`
    /// until this device checked one with this version.
    pub fn own_device_list(&self) -> Option<&[u8]> {
        self.state.own.list.as_deref()
    }

    /// Records the list of this account that an approver handed over, or
    /// that the account record carried, as checked: verified under this
    /// account's identity key. Call it once the device has its certificate
    /// and before its first `next_device_list` or `admit` of this account:
    /// from then on a list older than it is refused as `Older`, and until
    /// then a list that does not name this device is refused as
    /// `Unanchored`. A list older than one this device checked changes
    /// nothing; one with the same counter and other contents is refused.
    pub fn anchor_device_list(&mut self, list: &[u8]) -> Result<()> {
        self.own_certificate()?;
        self.transact(|d| d.anchor(list))
    }

    /// `anchor_device_list` inside a transaction: also run by
    /// `open_account_record` on the record's `deviceList`.
    pub(super) fn anchor(&mut self, list: &[u8]) -> Result<()> {
        let key = self.own_certificate()?.identity_key;
        let account = self.state.account.clone();
        let list = DeviceList::from_bytes(list)?;
        if list.account != account {
            return Err(Error::Membership(
                "the anchored list is of another account".into(),
            ));
        }
        if list.identity_key != key {
            return Err(Error::IdentityChanged {
                account,
                pinned: key,
                presented: list.identity_key,
            });
        }
        match self
            .state
            .trust
            .compare_list(&account, list.counter, &list.digest())
        {
            Err(ListRefused::Older) => return Ok(()),
            Err(_) => {
                return Err(Error::Membership(
                    "the anchored list conflicts with the list this device checked".into(),
                ));
            }
            Ok(()) => {}
        }
        let check = ListCheck {
            state: ListState::Checked {
                counter: list.counter,
            },
            identity_change: None,
            key: Some(key),
            first_contact: false,
            list: Some(list),
        };
        self.record(&account, &check);
        Ok(())
    }

    /// Certifies another device of this account, and remembers that this
    /// device vouched for it: `next_device_list` names it for a day, until a
    /// list does. Needs the identity key.
    pub fn certify_device(&mut self, request: &[u8], now_ms: u64) -> Result<DeviceCertificate> {
        let request = CertificateRequest::from_bytes(request)?;
        let cert = self
            .held_identity()?
            .certify(&self.state.account, &request)?;
        self.transact(|d| {
            let certified = &mut d.state.own.certified;
            certified.retain(|(id, at)| {
                *id != cert.device_id && now_ms.saturating_sub(*at) < CERTIFIED_KEEP_MS
            });
            certified.push((cert.device_id, now_ms));
            Ok(())
        })?;
        Ok(cert)
    }

    /// Records that the person signed out a device of this account here:
    /// the lists this device signs leave it out from now on. Then delete it
    /// on the server, publish the next list, and remove it from each
    /// conversation (`remove_unlisted`).
    pub fn sign_out(&mut self, device: DeviceId) -> Result<()> {
        if device == self.state.device_id {
            return Err(Error::State("a device cannot sign itself out"));
        }
        self.transact(|d| {
            let own = &mut d.state.own;
            own.certified.retain(|(id, _)| *id != device);
            if !own.signed_out.contains(&device) {
                own.signed_out.push(device);
            }
            Ok(())
        })
    }

    /// Checks that the accounts of several answers are distinct and, for a
    /// new group, that this account is not among them.
    fn check_answer_accounts(&self, answers: &[(String, Fetched)], new_group: bool) -> Result<()> {
        let mut seen = BTreeSet::new();
        for (account, _) in answers {
            validate_account(account)?;
            if new_group && *account == self.state.account {
                return Err(Error::Membership(
                    "this account's answer goes in `own`".into(),
                ));
            }
            if !seen.insert(account) {
                return Err(Error::Membership(format!("{account} is named twice")));
            }
        }
        Ok(())
    }

    /// The decision for one answer, and the key packages it lets in. Runs
    /// inside a transaction: it records a list that checks.
    fn admission(
        &mut self,
        account: &str,
        answer: &Fetched,
        group: bool,
        with_work: bool,
        now_ms: u64,
    ) -> Result<(Admission, Ready)> {
        validate_account(account)?;
        let check = self.check_list(account, answer)?;
        self.record(account, &check);
        let packages = answer.as_ref().map_or(&[][..], |a| &a.key_packages[..]);
        let (ready, mut held) = self.sort_packages(account, &check, packages, group);
        let devices = check
            .list
            .as_ref()
            .map(|l| l.devices.clone())
            .unwrap_or_default();
        let me = self.device_ref();
        for id in &devices {
            let r = DeviceRef {
                account: account.to_owned(),
                device_id: *id,
            };
            let accounted = r == me
                || ready.iter().any(|(_, c)| c.device_id == *id)
                || held.iter().any(|h| h.device.as_ref() == Some(&r));
            if !accounted {
                held.push(Held {
                    device: Some(r),
                    why: HeldWhy::NoKeyPackage,
                });
            }
        }
        let work = match (&check.list, with_work) {
            (Some(list), true) => self.work(account, &list.devices, check.key, now_ms)?,
            _ => Vec::new(),
        };
        let mut ready_ids: Vec<DeviceId> = ready.iter().map(|(_, c)| c.device_id).collect();
        ready_ids.sort();
        Ok((
            Admission {
                account: account.to_owned(),
                list: check.state,
                identity_change: check.identity_change,
                devices,
                ready: ready_ids,
                held,
                work,
            },
            ready,
        ))
    }

    /// Steps 1 to 4 of admission (`docs/wire.md` 7.4.5): was there an
    /// answer, do its identity keys agree with each other and the pin, is
    /// the list the account's, and is it not older than the one checked.
    /// Changes nothing.
    fn check_list(&self, account: &str, answer: &Fetched) -> Result<ListCheck> {
        let pinned = if account == self.state.account {
            Some(self.own_certificate()?.identity_key)
        } else {
            self.state.trust.get(account).map(|p| p.identity_key)
        };
        let refused = |r| ListCheck {
            state: ListState::Refused(r),
            identity_change: None,
            key: pinned,
            first_contact: false,
            list: None,
        };
        let Some(answer) = answer else {
            return Ok(refused(ListRefused::Unanswered));
        };
        let presented = match answer.identity_key.as_deref().map(<[u8; 32]>::try_from) {
            None => None,
            Some(Ok(key)) => Some(key),
            Some(Err(_)) => return Ok(refused(ListRefused::Invalid)),
        };
        let list = match answer.device_list.as_deref().map(DeviceList::from_bytes) {
            None => None,
            Some(Ok(list)) => Some(list),
            Some(Err(_)) => return Ok(refused(ListRefused::Invalid)),
        };
        if list.as_ref().is_some_and(|l| l.account != account) {
            return Ok(refused(ListRefused::OtherAccount));
        }
        let key = pinned
            .or(presented)
            .or(list.as_ref().map(|l| l.identity_key));
        for k in presented
            .iter()
            .chain(list.as_ref().map(|l| &l.identity_key))
        {
            if Some(*k) != key {
                return Ok(match pinned {
                    Some(pinned) => ListCheck {
                        identity_change: Some(IdentityChange {
                            account: account.to_owned(),
                            pinned,
                            presented: *k,
                        }),
                        ..refused(ListRefused::IdentityChanged)
                    },
                    None => refused(ListRefused::Invalid),
                });
            }
        }
        let Some(list) = list else {
            let state = if self.state.trust.device_list(account).is_some() {
                ListState::Refused(ListRefused::Withheld)
            } else {
                ListState::NeverPublished
            };
            return Ok(ListCheck {
                state,
                identity_change: None,
                key,
                first_contact: false,
                list: None,
            });
        };
        if let Err(r) = self
            .state
            .trust
            .compare_list(account, list.counter, &list.digest())
        {
            return Ok(refused(r));
        }
        // A device added to the account has nothing recorded until its
        // approver's list is anchored. Without it, only a list that names
        // the device is taken: one signed after the device existed, which
        // no replay of a list from before it can be (`docs/wire.md` 3.3).
        if account == self.state.account
            && !self.state.own.created
            && self.state.trust.device_list(account).is_none()
            && !list.devices.contains(&self.state.device_id)
        {
            return Ok(refused(ListRefused::Unanchored));
        }
        Ok(ListCheck {
            state: ListState::Checked {
                counter: list.counter,
            },
            identity_change: None,
            key,
            first_contact: pinned.is_none(),
            list: Some(list),
        })
    }

    /// Records a list that checked, and pins its key at first contact.
    fn record(&mut self, account: &str, check: &ListCheck) {
        let (Some(list), Some(key)) = (&check.list, check.key) else {
            return;
        };
        if check.first_contact {
            self.state.trust.pin_new(account, key);
        }
        self.state
            .trust
            .record_list(account, list.counter, list.digest(), &list.devices);
        if account == self.state.account {
            let own = &mut self.state.own;
            own.listed |= list.devices.contains(&self.state.device_id);
            own.list = Some(list.to_bytes());
            own.pending = None;
        }
    }

    /// Step 5 of admission: each key package is the device its own
    /// certificate names, and is ready only when that certificate names the
    /// account, under its key, and a device of its checked list, once per
    /// device. A bad package holds back only itself. Packages of this
    /// device are left out.
    fn sort_packages(
        &self,
        account: &str,
        check: &ListCheck,
        packages: &[Vec<u8>],
        group: bool,
    ) -> (Ready, Vec<Held>) {
        let me = self.device_ref();
        let mut ready: Ready = Vec::new();
        let mut held = Vec::new();
        for bytes in packages {
            let parsed = KeyPackageIn::tls_deserialize_exact(bytes)
                .ok()
                .and_then(|kp| {
                    kp.validate(self.provider.crypto(), ProtocolVersion::Mls10)
                        .ok()
                })
                .filter(|kp| kp.ciphersuite() == CIPHERSUITE);
            let Some((kp, cert)) = parsed.and_then(|kp| {
                let leaf = kp.leaf_node();
                let cert =
                    certificate_of(leaf.credential(), leaf.signature_key().as_slice()).ok()?;
                Some((kp, cert))
            }) else {
                held.push(Held {
                    device: None,
                    why: HeldWhy::Invalid,
                });
                continue;
            };
            let r = DeviceRef::from(&cert);
            if r == me {
                continue;
            }
            let leaf = kp.leaf_node();
            let leaf_check = self.check_leaf(
                leaf.credential(),
                leaf.signature_key().as_slice(),
                &mut BTreeMap::new(),
            );
            let why = if cert.account != account {
                Some(HeldWhy::OtherAccount)
            } else if let Err(e) = leaf_check {
                Some(match e {
                    Error::IdentityChanged { .. } => HeldWhy::IdentityChanged,
                    _ => HeldWhy::Invalid,
                })
            } else if check.key.is_some_and(|k| k != cert.identity_key) {
                Some(HeldWhy::IdentityChanged)
            } else if let Some(list) = &check.list {
                if !list.devices.contains(&cert.device_id) {
                    Some(HeldWhy::NotListed)
                } else if group && !supports_groups(kp.leaf_node()) {
                    Some(HeldWhy::NeedsUpdate)
                } else if group && !is_timeless(kp.life_time()) && !self.skipping_own_checks() {
                    Some(HeldWhy::Invalid)
                } else if ready.iter().any(|(_, c)| c.device_id == cert.device_id) {
                    Some(HeldWhy::Duplicate)
                } else {
                    None
                }
            } else {
                Some(HeldWhy::ListNotChecked)
            };
            match why {
                Some(why) => held.push(Held {
                    device: Some(r),
                    why,
                }),
                None => ready.push((kp, cert)),
            }
        }
        (ready, held)
    }

    /// Step 6 of admission: for each conversation of this device that the
    /// account is in (each of them, for this account), the listed devices
    /// it lacks, the members the list dropped, and whether this device acts
    /// now. A conversation where the account's devices are under another
    /// identity key is left to `let_back_in`.
    fn work(
        &mut self,
        account: &str,
        listed: &[DeviceId],
        key: Option<[u8; 32]>,
        now_ms: u64,
    ) -> Result<Vec<Work>> {
        let own = account == self.state.account;
        let me = self.device_ref();
        if own && !listed.contains(&me.device_id) {
            // Not on its own list yet, or signed out: it acts on nothing.
            return Ok(Vec::new());
        }
        let own_key = self.own_certificate()?.identity_key;
        let ids: Vec<GroupIdBytes> = self
            .state
            .groups
            .keys()
            .map(|id| GroupIdBytes(id.clone()))
            .collect();
        let mut out = Vec::new();
        let mut live = BTreeSet::new();
        for group_id in ids {
            let kind = self.meta(&group_id)?.kind.clone();
            let group = self.load_group(&group_id)?;
            if !group.is_active() {
                continue;
            }
            let members = self.member_certificates(&group)?;
            let theirs: Vec<&DeviceCertificate> = members
                .iter()
                .map(|(_, c)| c)
                .filter(|c| c.account == account)
                .collect();
            let concerned = own
                || match &kind {
                    GroupKind::Dm { peer } => peer == account,
                    GroupKind::Group => !theirs.is_empty(),
                };
            if !concerned || theirs.iter().any(|c| Some(c.identity_key) != key) {
                continue;
            }
            let present: BTreeSet<DeviceId> = theirs.iter().map(|c| c.device_id).collect();
            let add: Vec<DeviceId> = listed
                .iter()
                .filter(|id| !present.contains(id) && !(own && **id == me.device_id))
                .copied()
                .collect();
            let remove: Vec<DeviceRef> = theirs
                .iter()
                .filter(|c| !listed.contains(&c.device_id))
                .map(|c| DeviceRef::from(*c))
                .filter(|r| *r != me)
                .collect();
            if add.is_empty() && remove.is_empty() {
                continue;
            }
            let role = if own {
                Role::Own
            } else if matches!(kind, GroupKind::Dm { .. }) {
                Role::Peer
            } else {
                let settings = settings_in(group.extensions())?
                    .ok_or_else(|| malformed("group", "no settings"))?;
                let mine = Admin {
                    account: self.state.account.clone(),
                    identity_key: own_key,
                };
                if admins_present(&settings, &members).contains(&mine) {
                    Role::Admin
                } else {
                    Role::Member
                }
            };
            let mut since = |device: DeviceId, removal: bool| {
                let gap = (group_id.0.clone(), account.to_owned(), device, removal);
                live.insert(gap.clone());
                *self.gaps.entry(gap).or_insert(now_ms)
            };
            let first_add = add.iter().map(|id| since(*id, false)).min();
            let first_remove = remove.iter().map(|r| since(r.device_id, true)).min();
            let waited = |first: Option<u64>, grace: u64| {
                first.is_some_and(|f| now_ms.saturating_sub(f) >= grace)
            };
            let (add_due, remove_due) = match role {
                Role::Own => (!add.is_empty(), !remove.is_empty()),
                Role::Peer | Role::Admin => (
                    waited(first_add, ADD_GRACE_MS),
                    waited(first_remove, REMOVE_GRACE_MS),
                ),
                Role::Member => (false, false),
            };
            out.push(Work {
                group_id,
                add,
                remove,
                role,
                add_due,
                remove_due,
            });
        }
        self.gaps
            .retain(|gap, _| gap.1 != account || live.contains(gap));
        Ok(out)
    }
}

/// The key packages to add, and their devices sorted.
fn split(ready: Ready) -> (Vec<KeyPackage>, Vec<DeviceRef>) {
    let mut added: Vec<DeviceRef> = ready.iter().map(|(_, c)| DeviceRef::from(c)).collect();
    added.sort();
    (ready.into_iter().map(|(kp, _)| kp).collect(), added)
}

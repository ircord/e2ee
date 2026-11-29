//! Groups of several accounts, candidate commits, rejoining, and signed
//! device lists (`docs/wire.md`, sections 3.3, 7.4 and 7.5).

use super::*;
use crate::group::{Admin, MAX_GROUP_ACCOUNTS, MAX_GROUP_DEVICES, RejoinRequest};

/// A new group, ready to be sent: the Welcome goes to every added account.
#[derive(Clone, Debug)]
pub struct GroupCreated {
    pub group_id: GroupIdBytes,
    pub settings: GroupSettings,
    pub members: Vec<DeviceRef>,
    /// The commit that added every device. Only its creator needs it; it is
    /// never sent.
    pub commit: Vec<u8>,
    /// The Welcome for every added device.
    pub welcome: Vec<u8>,
}

/// A group this device joined from a Welcome.
#[derive(Clone, Debug)]
pub struct GroupJoined {
    pub group_id: GroupIdBytes,
    pub settings: GroupSettings,
    pub members: Vec<DeviceRef>,
    /// The member whose commit added this device.
    pub inviter: DeviceRef,
    /// Identity keys in the group that differ from this device's pins.
    pub identity_changes: Vec<IdentityChange>,
    /// The Welcome answered this device's rejoin request and replaced its
    /// stale state of the group.
    pub rejoined: bool,
}

/// The candidate a device accepted for an epoch.
// One value per settled epoch, matched on at once, like `Received`.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Accepted {
    /// This device's own pending commit: it is now merged.
    Own { epoch: u64 },
    /// Another member's commit, applied.
    Applied(CommitApplied),
}

/// The outcome of trying the candidates for one epoch in position order.
#[derive(Clone, Debug)]
pub struct Resolution {
    /// The index of the first candidate the core accepted, and what it did.
    /// `None` if it accepted none: the device stays where it was, with its
    /// own pending commit if it had one.
    pub accepted: Option<(usize, Accepted)>,
    /// The candidates tried before it and refused, with why.
    pub rejected: Vec<(usize, Error)>,
}

/// The devices of a group after a change: no device twice, one identity key
/// per account, and within the size limits.
fn check_tree<'a>(certs: impl Iterator<Item = &'a DeviceCertificate>) -> Result<()> {
    let mut keys: BTreeMap<&str, [u8; 32]> = BTreeMap::new();
    let mut devices = BTreeSet::new();
    for c in certs {
        if !devices.insert(DeviceRef::from(c)) {
            return Err(Error::Membership("one device appears twice".into()));
        }
        if *keys.entry(&c.account).or_insert(c.identity_key) != c.identity_key {
            return Err(Error::Membership(format!(
                "two identity keys for {}",
                c.account
            )));
        }
    }
    if keys.len() > MAX_GROUP_ACCOUNTS {
        return Err(Error::Membership(format!(
            "a group holds at most {MAX_GROUP_ACCOUNTS} accounts"
        )));
    }
    if devices.len() > MAX_GROUP_DEVICES {
        return Err(Error::Membership(format!(
            "a group holds at most {MAX_GROUP_DEVICES} devices"
        )));
    }
    Ok(())
}

fn same_admin(a: &Admin, c: &DeviceCertificate) -> bool {
    a.account == c.account && a.identity_key == c.identity_key
}

/// The admins present in a group: the leaves the settings name, or, when
/// none is present, the leaf with the lowest index (`docs/wire.md` 7.4.3).
fn admins_present(
    settings: &GroupSettings,
    members: &[(LeafNodeIndex, DeviceCertificate)],
) -> BTreeSet<Admin> {
    let as_admin = |c: &DeviceCertificate| Admin {
        account: c.account.clone(),
        identity_key: c.identity_key,
    };
    let mut set: BTreeSet<Admin> = members
        .iter()
        .filter(|(_, c)| settings.names_admin(&c.account, &c.identity_key))
        .map(|(_, c)| as_admin(c))
        .collect();
    if set.is_empty()
        && let Some((_, c)) = members.iter().min_by_key(|(i, _)| i.u32())
    {
        set.insert(as_admin(c));
    }
    set
}

impl<S: Storage> Device<S> {
    /// Starts a group titled `title`. `key_packages` holds one key package
    /// for each device to add: the people picked, and this account's other
    /// devices. Each must declare support for groups, and be of a device in
    /// `expected`, as its own certificate names it: the devices the caller
    /// means to add, from the device lists it checked (`docs/wire.md`
    /// 7.4.5). A device in `expected` without a package is not an error.
    /// The device merges the commit at once and becomes the group's
    /// creator.
    pub fn create_group(
        &mut self,
        title: &str,
        key_packages: &[Vec<u8>],
        expected: &[DeviceRef],
    ) -> Result<GroupCreated> {
        let own = self.own_certificate()?.clone();
        let settings = GroupSettings::new(
            title,
            Admin {
                account: own.account.clone(),
                identity_key: own.identity_key,
            },
        )?;
        self.transact(|d| {
            let mut new_pins = BTreeMap::new();
            let (kps, mut refs) =
                d.check_key_packages(None, key_packages, Some(expected), &mut new_pins)?;
            if !refs.iter().any(|r| r.account != d.state.account) {
                return Err(Error::Membership("a group needs another account".into()));
            }
            let certs = kps
                .iter()
                .map(|kp| {
                    let leaf = kp.leaf_node();
                    certificate_of(leaf.credential(), leaf.signature_key().as_slice())
                })
                .collect::<Result<Vec<_>>>()?;
            check_tree(core::iter::once(&own).chain(certs.iter()))?;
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
            for (account, key) in new_pins {
                d.state.trust.pin_new(&account, key);
            }
            d.state
                .groups
                .insert(group_id.clone(), GroupMeta::new(GroupKind::Group));
            refs.push(DeviceRef::from(&own));
            refs.sort();
            Ok(GroupCreated {
                group_id: GroupIdBytes(group_id),
                settings: settings.clone(),
                members: refs,
                commit: ser("commit", &commit)?,
                welcome: ser("welcome", &welcome)?,
            })
        })
    }

    /// Joins a group from a Welcome, after checking every member. An
    /// identity key that differs from a pin is reported, not refused. A
    /// Welcome for a group this device already holds is accepted only while
    /// it has asked to rejoin that group, and replaces its state.
    pub fn join_group(&mut self, welcome: &[u8]) -> Result<GroupJoined> {
        self.own_certificate()?;
        self.transact(|d| {
            let MlsMessageBodyIn::Welcome(welcome) = parse_message("welcome", welcome)?.extract()
            else {
                return Err(malformed("welcome", "not a Welcome"));
            };
            let processed = ProcessedWelcome::new_from_welcome(
                &d.provider,
                &join_config(GROUP_PAST_EPOCHS),
                welcome,
            )
            .map_err(mls)?;
            let group_id = processed
                .unverified_group_info()
                .group_id()
                .as_slice()
                .to_vec();
            if group_id.len() != GROUP_ID_LEN {
                return Err(malformed("welcome", "group id has the wrong length"));
            }
            // A Welcome for a group this device holds replaces it only if it
            // answers this device's outstanding rejoin request: made for the
            // key package of the request, by a member of the old state that
            // may readmit it, at a later epoch.
            let old = match d.state.groups.get(&group_id) {
                Some(GroupMeta {
                    kind: GroupKind::Group,
                    rejoin: Some(kp),
                    ..
                }) => {
                    let own = processed
                        .own_key_package()
                        .ok_or(Error::State("a Welcome without this device's key package"))?;
                    if ser("key package", own)? != *kp {
                        return Err(Error::State(
                            "already a member of this group: the Welcome does not answer its rejoin request",
                        ));
                    }
                    let id = GroupIdBytes(group_id.clone());
                    let group = d.load_group(&id)?;
                    let settings = settings_in(group.extensions())?
                        .ok_or_else(|| malformed("group", "no settings"))?;
                    let members = d.member_certificates(&group)?;
                    Some((id, group, settings, members))
                }
                Some(_) => return Err(Error::State("already a member of this group")),
                None => None,
            };
            if let Some((_, group, ..)) = &old {
                // OpenMLS refuses a Welcome for a group it holds: delete the
                // old state first, inside this transaction.
                MlsGroup::load(d.provider.storage(), group.group_id())
                    .map_err(mls)?
                    .ok_or(Error::UnknownGroup)?
                    .delete(d.provider.storage())
                    .map_err(mls)?;
            }
            let staged = processed
                .into_staged_welcome(&d.provider, None)
                .map_err(mls)?;
            if staged.group_context().ciphersuite() != CIPHERSUITE {
                return Err(malformed("welcome", "unsupported cipher suite"));
            }
            let settings = settings_in(staged.group_context().extensions())?.ok_or_else(|| {
                Error::Membership("this Welcome is for a direct message, not a group".into())
            })?;
            let mut new_pins = BTreeMap::new();
            let mut changes = BTreeSet::new();
            let mut certs = Vec::new();
            for m in staged.members() {
                certs.push(d.check_group_leaf(
                    &m.credential,
                    &m.signature_key,
                    &mut new_pins,
                    &mut changes,
                )?);
            }
            check_tree(certs.iter())?;
            let sender = staged.welcome_sender().map_err(mls)?;
            let inviter_cert =
                certificate_of(sender.credential(), sender.signature_key().as_slice())?;
            let inviter = DeviceRef::from(&inviter_cert);
            let rejoined = match old {
                None => false,
                Some((id, group, settings, members)) => {
                    let known = members.iter().any(|(_, c)| {
                        DeviceRef::from(c) == inviter && c.identity_key == inviter_cert.identity_key
                    });
                    let may_readmit = inviter_cert.account == d.state.account
                        || admins_present(&settings, &members).contains(&Admin {
                            account: inviter_cert.account.clone(),
                            identity_key: inviter_cert.identity_key,
                        });
                    if !known || !may_readmit {
                        return Err(Error::Membership(
                            "the Welcome comes from no one who may readmit this device".into(),
                        ));
                    }
                    if staged.group_context().epoch().as_u64() <= group.epoch().as_u64() {
                        return Err(Error::Membership(
                            "the Welcome is not later than this device's state".into(),
                        ));
                    }
                    d.state.groups.remove(&id.0);
                    true
                }
            };
            staged.into_group(&d.provider).map_err(mls)?;
            for (account, key) in new_pins {
                d.state.trust.pin_new(&account, key);
            }
            d.state
                .groups
                .insert(group_id.clone(), GroupMeta::new(GroupKind::Group));
            let mut members: Vec<DeviceRef> = certs.iter().map(DeviceRef::from).collect();
            members.sort();
            Ok(GroupJoined {
                group_id: GroupIdBytes(group_id),
                settings,
                members,
                inviter,
                identity_changes: changes.into_iter().collect(),
                rejoined,
            })
        })
    }

    /// A group's title, creator and admins.
    pub fn group_settings(&self, group_id: &GroupIdBytes) -> Result<GroupSettings> {
        if self.meta(group_id)?.kind != GroupKind::Group {
            return Err(Error::State("a direct message has no group settings"));
        }
        settings_in(self.load_group(group_id)?.extensions())?
            .ok_or_else(|| malformed("group", "no settings"))
    }

    /// The admins present in a group now, by the rule every device applies
    /// to commits: those the settings name, or the fallback member when
    /// none of them is left.
    pub fn admins(&self, group_id: &GroupIdBytes) -> Result<Vec<Admin>> {
        let settings = self.group_settings(group_id)?;
        let group = self.load_group(group_id)?;
        Ok(
            admins_present(&settings, &self.member_certificates(&group)?)
                .into_iter()
                .collect(),
        )
    }

    /// Removes every device of these accounts from a group. Needs an admin.
    pub fn remove_accounts(
        &mut self,
        group_id: &GroupIdBytes,
        accounts: &[String],
    ) -> Result<Commit> {
        if accounts.contains(&self.state.account) {
            return Err(Error::State(
                "a device cannot remove its own account: send `left` instead",
            ));
        }
        let group = self.load_group(group_id)?;
        let devices: Vec<DeviceRef> = self
            .member_certificates(&group)?
            .iter()
            .filter(|(_, c)| accounts.contains(&c.account))
            .map(|(_, c)| DeviceRef::from(c))
            .collect();
        if devices.is_empty() {
            return Err(Error::Membership(
                "none of those accounts is in the group".into(),
            ));
        }
        self.remove_devices(group_id, &devices)
    }

    fn commit_settings(
        &mut self,
        group_id: &GroupIdBytes,
        settings: GroupSettings,
    ) -> Result<Commit> {
        settings.check()?;
        self.transact(|d| {
            let mut group = d.load_group(group_id)?;
            let epoch = group.epoch().as_u64();
            let (commit, welcome, group_info) = group
                .update_group_context_extensions(&d.provider, group_extensions(&settings)?, &d.key)
                .map_err(mls)?;
            d.check_own_commit(group_id, &group)?;
            let out = Self::commit_out(group_id, epoch, &commit, welcome, group_info)?;
            d.hold_pending(group_id, &out)?;
            Ok(out)
        })
    }

    /// Renames a group. Needs an admin.
    pub fn set_group_title(&mut self, group_id: &GroupIdBytes, title: &str) -> Result<Commit> {
        let mut settings = self.group_settings(group_id)?;
        settings.title = title.to_owned();
        self.commit_settings(group_id, settings)
    }

    /// The identity key the leaves of `account` carry in a group.
    fn identity_in_group(&self, group_id: &GroupIdBytes, account: &str) -> Result<[u8; 32]> {
        let group = self.load_group(group_id)?;
        self.member_certificates(&group)?
            .into_iter()
            .find(|(_, c)| c.account == account)
            .map(|(_, c)| c.identity_key)
            .ok_or_else(|| Error::Membership(format!("{account} is not in the group")))
    }

    /// Makes a member an admin, or no longer one. Needs the creator.
    pub fn set_admin(
        &mut self,
        group_id: &GroupIdBytes,
        account: &str,
        admin: bool,
    ) -> Result<Commit> {
        let mut settings = self.group_settings(group_id)?;
        if account == settings.creator.account {
            return Err(Error::State("the creator is always an admin"));
        }
        settings.admins.retain(|a| a.account != account);
        if admin {
            let identity_key = self.identity_in_group(group_id, account)?;
            settings.admins.push(Admin {
                account: account.to_owned(),
                identity_key,
            });
            settings.admins.sort();
        }
        self.commit_settings(group_id, settings)
    }

    /// Hands the group over to another member, who becomes its creator. The
    /// old creator stays an admin. Needs the creator.
    pub fn hand_over(&mut self, group_id: &GroupIdBytes, account: &str) -> Result<Commit> {
        let mut settings = self.group_settings(group_id)?;
        if account == settings.creator.account {
            return Err(Error::State("that account is the creator already"));
        }
        let identity_key = self.identity_in_group(group_id, account)?;
        let old = core::mem::replace(
            &mut settings.creator,
            Admin {
                account: account.to_owned(),
                identity_key,
            },
        );
        settings.admins.retain(|a| a.account != account);
        settings.admins.push(old);
        settings.admins.sort();
        self.commit_settings(group_id, settings)
    }

    /// Tries the candidate commits for the current epoch in position order
    /// and applies the first one the core accepts (`docs/wire.md` 7.5). This
    /// device's own pending commit, recognised by its bytes, is one of the
    /// candidates: reaching it first merges it, accepting another first
    /// drops it. Each refused candidate leaves the device as it was.
    pub fn apply_candidates(
        &mut self,
        group_id: &GroupIdBytes,
        candidates: &[Vec<u8>],
    ) -> Result<Resolution> {
        self.meta(group_id)?;
        let mut rejected = Vec::new();
        for (i, candidate) in candidates.iter().enumerate() {
            let own = self.meta(group_id)?.pending.as_deref() == Some(candidate.as_slice());
            match self.try_candidate(group_id, candidate) {
                Ok(accepted) => {
                    return Ok(Resolution {
                        accepted: Some((i, accepted)),
                        rejected,
                    });
                }
                // A failure of this device, not a refusal of the candidate:
                // going on to the next one would leave the order every other
                // device follows. The device is as it was; the caller retries.
                Err(e)
                    if own
                        || matches!(e, Error::Storage(_) | Error::UnknownGroup | Error::Random) =>
                {
                    return Err(e);
                }
                Err(e) => rejected.push((i, e)),
            }
        }
        Ok(Resolution {
            accepted: None,
            rejected,
        })
    }

    fn try_candidate(&mut self, group_id: &GroupIdBytes, candidate: &[u8]) -> Result<Accepted> {
        let pending = self.meta(group_id)?.pending.clone();
        if pending.as_deref() == Some(candidate) {
            return self.transact(|d| {
                let mut group = d.load_group(group_id)?;
                group.merge_pending_commit(&d.provider).map_err(mls)?;
                d.clear_pending(group_id);
                if let Some(meta) = d.state.groups.get_mut(&group_id.0) {
                    meta.rejoin = None;
                }
                Ok(Accepted::Own {
                    epoch: group.epoch().as_u64(),
                })
            });
        }
        let protocol = parse_message("commit", candidate)?
            .try_into_protocol_message()
            .map_err(mls)?;
        if protocol.group_id().as_slice() != group_id.0.as_slice() {
            return Err(malformed("commit", "for another group"));
        }
        self.transact(|d| {
            let mut group = d.load_group(group_id)?;
            if pending.is_some() {
                group
                    .clear_pending_commit(d.provider.storage())
                    .map_err(mls)?;
                d.clear_pending(group_id);
            }
            d.apply_commit(group_id, group, protocol)
                .map(Accepted::Applied)
        })
    }

    /// Asks to be let back into a group this device lost step with: a fresh
    /// key package, signed with the device key, for the conversation to see.
    /// A Welcome for the group then replaces this device's state of it.
    pub fn rejoin_request(&mut self, group_id: &GroupIdBytes) -> Result<Vec<u8>> {
        if self.meta(group_id)?.kind != GroupKind::Group {
            return Err(Error::State("only a group member asks to rejoin"));
        }
        let epoch = self.epoch(group_id)?;
        let group_id_bytes: [u8; GROUP_ID_LEN] = group_id
            .0
            .as_slice()
            .try_into()
            .map_err(|_| malformed("group id", "wrong length"))?;
        self.transact(|d| {
            let credential = d.credential()?;
            let bundle = KeyPackage::builder()
                .leaf_node_capabilities(capabilities())
                .key_package_lifetime(timeless())
                .build(CIPHERSUITE, &d.provider, &d.key, credential)
                .map_err(mls)?;
            let kp = ser("key package", bundle.key_package())?;
            if let Some(meta) = d.state.groups.get_mut(&group_id.0) {
                meta.rejoin = Some(kp.clone());
            }
            Ok(RejoinRequest::sign(&d.key, group_id_bytes, epoch, kp).to_bytes())
        })
    }

    /// Lets a stale device back in from its rejoin request: one commit that
    /// removes its old leaf and adds its fresh key package. `irc_account` is
    /// the account the request arrived from. Open to the device's own
    /// account and to admins.
    pub fn readmit(
        &mut self,
        group_id: &GroupIdBytes,
        request: &[u8],
        irc_account: &str,
    ) -> Result<Commit> {
        let request = RejoinRequest::from_bytes(request)?;
        if request.group_id.as_slice() != group_id.0.as_slice() {
            return Err(malformed("rejoin request", "for another group"));
        }
        self.transact(|d| {
            if d.meta(group_id)?.kind != GroupKind::Group {
                return Err(Error::State("only groups take rejoin requests"));
            }
            let mut new_pins = BTreeMap::new();
            let (kps, refs) = d.check_key_packages(
                None,
                core::slice::from_ref(&request.key_package),
                None,
                &mut new_pins,
            )?;
            let key: [u8; 32] = kps[0]
                .leaf_node()
                .signature_key()
                .as_slice()
                .try_into()
                .map_err(|_| malformed("key package", "signature key is not 32 bytes"))?;
            request.verify(&key)?;
            let target = &refs[0];
            if target.account != irc_account {
                return Err(Error::SenderMismatch {
                    credential: target.account.clone(),
                    irc_account: irc_account.to_owned(),
                });
            }
            let mut group = d.load_group(group_id)?;
            let (index, _) = d
                .member_certificates(&group)?
                .into_iter()
                .find(|(_, c)| DeviceRef::from(c) == *target)
                .ok_or_else(|| {
                    Error::Membership("that device is not in the group: add it instead".into())
                })?;
            let epoch = group.epoch().as_u64();
            // A device that asks back in is behind. A request replayed after
            // it was answered names a key package already in the tree.
            if request.epoch >= epoch {
                return Err(Error::Membership(
                    "the rejoin request is not behind the group".into(),
                ));
            }
            let fresh = kps[0].leaf_node().encryption_key();
            if group
                .members()
                .any(|m| openmls::treesync::EncryptionKey::from(m.encryption_key) == *fresh)
            {
                return Err(Error::Membership(
                    "the rejoin request was answered already".into(),
                ));
            }
            let msgs = group
                .swap_members(&d.provider, &d.key, &[index], &kps)
                .map_err(mls)?;
            d.check_own_commit(group_id, &group)?;
            let out = Commit {
                group_id: group_id.clone(),
                epoch,
                commit: ser("commit", &msgs.commit)?,
                welcome: Some(ser("welcome", &msgs.welcome)?),
                group_info: msgs.group_info.map(|g| ser("group info", &g)).transpose()?,
            };
            d.hold_pending(group_id, &out)?;
            Ok(out)
        })
    }

    /// Lets a person who started fresh back in, or replaces all of an
    /// account's devices: one commit that removes every device of
    /// `account` and adds the key packages, which must all be of that
    /// account, and not this device's own. Each must be of a device in
    /// `expected`, as its own certificate names it: the devices of the
    /// account's newest checked device list (`docs/wire.md` 7.4.5). Needs an
    /// admin. An admin who had pinned the old identity acknowledges the
    /// change first (`accept_identity_change`).
    pub fn let_back_in(
        &mut self,
        group_id: &GroupIdBytes,
        account: &str,
        key_packages: &[Vec<u8>],
        expected: &[DeviceRef],
    ) -> Result<Commit> {
        if account == self.state.account {
            return Err(Error::State(
                "use add_devices and remove_devices for own devices",
            ));
        }
        self.transact(|d| {
            if d.meta(group_id)?.kind != GroupKind::Group {
                return Err(Error::State("only groups let people back in"));
            }
            let mut new_pins = BTreeMap::new();
            let (kps, refs) =
                d.check_key_packages(None, key_packages, Some(expected), &mut new_pins)?;
            if refs.is_empty() || refs.iter().any(|r| r.account != account) {
                return Err(Error::Membership(format!(
                    "the key packages must all be of {account}"
                )));
            }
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
            for (account, key) in new_pins {
                d.state.trust.pin_new(&account, key);
            }
            let out = Self::commit_out(group_id, epoch, &commit, welcome, group_info)?;
            d.hold_pending(group_id, &out)?;
            Ok(out)
        })
    }

    /// Tests only: lets this device build group commits that break the
    /// admin rule, to check that every other device refuses them.
    #[cfg(feature = "fuzzing")]
    pub fn skip_own_checks_for_tests(&mut self) {
        self.skip_own_checks = true;
    }

    /// Tests only: a key package that supports groups but expires, as
    /// OpenMLS makes it by default.
    #[cfg(feature = "fuzzing")]
    pub fn expiring_key_package_for_tests(&mut self) -> Result<Vec<u8>> {
        self.transact(|d| {
            let credential = d.credential()?;
            let bundle = KeyPackage::builder()
                .leaf_node_capabilities(capabilities())
                .build(CIPHERSUITE, &d.provider, &d.key, credential)
                .map_err(mls)?;
            ser("key package", bundle.key_package())
        })
    }

    /// Tests only: a key package as a phase 1 device made it, without
    /// support for groups.
    #[cfg(feature = "fuzzing")]
    pub fn legacy_key_package_for_tests(&mut self) -> Result<Vec<u8>> {
        self.transact(|d| {
            let credential = d.credential()?;
            let bundle = KeyPackage::builder()
                .leaf_node_capabilities(Capabilities::new(
                    None,
                    Some(&[CIPHERSUITE]),
                    Some(&[ExtensionType::LastResort]),
                    None,
                    Some(&[CredentialType::Basic]),
                ))
                .build(CIPHERSUITE, &d.provider, &d.key, credential)
                .map_err(mls)?;
            ser("key package", bundle.key_package())
        })
    }

    /// Signs this account's device list: the given devices, with a counter
    /// one above the highest seen. Needs the identity key. Changes nothing
    /// on this device: it records a list only through `check_device_list`,
    /// so check the list the server keeps once it accepted this one. When
    /// another device signed the same counter first, the server refuses this
    /// list; read and check the server's, then sign again on top of it. A
    /// device that the newest list no longer names was signed out: it signs
    /// no list, and a pending approval it was making fails
    /// (`docs/wire.md` 3.3).
    pub fn sign_device_list(&self, devices: &[DeviceId]) -> Result<Vec<u8>> {
        let identity = self
            .identity
            .as_ref()
            .ok_or(Error::State("this device does not hold the identity key"))?;
        let account = self.state.account.clone();
        let counter = self
            .state
            .trust
            .device_list(&account)
            .map_or(1, |l| l.counter + 1);
        Ok(DeviceList::sign(identity, &account, counter, devices)?.to_bytes())
    }

    /// Checks a signed device list against the pinned identity key and the
    /// newest list seen for the account, records it, and reports the devices
    /// of the account in this device's groups that the list no longer names.
    pub fn check_device_list(&mut self, bytes: &[u8]) -> Result<DeviceListChecked> {
        let list = DeviceList::from_bytes(bytes)?;
        let pinned = if list.account == self.state.account {
            self.own_certificate()?.identity_key
        } else {
            self.state
                .trust
                .get(&list.account)
                .map(|p| p.identity_key)
                .ok_or(Error::State("no identity is pinned for that account"))?
        };
        if pinned != list.identity_key {
            return Err(Error::IdentityChanged {
                account: list.account.clone(),
                pinned,
                presented: list.identity_key,
            });
        }
        let mut stale = Vec::new();
        for id in self.state.groups.keys() {
            let id = GroupIdBytes(id.clone());
            let group = self.load_group(&id)?;
            for (_, c) in self.member_certificates(&group)? {
                if c.account == list.account && !list.devices.contains(&c.device_id) {
                    stale.push((id.clone(), DeviceRef::from(&c)));
                }
            }
        }
        self.transact(|d| {
            d.state
                .trust
                .see_list(&list.account, list.counter, list.digest())
        })?;
        Ok(DeviceListChecked {
            account: list.account,
            counter: list.counter,
            devices: list.devices,
            stale,
        })
    }

    /// Refuses to send into a group that holds a device whose identity key
    /// differs from a pin the person verified, or from this account's own
    /// (`docs/wire.md` 4, rule 5).
    pub(super) fn check_can_send(&self, group: &MlsGroup) -> Result<()> {
        let own = self.own_certificate()?;
        for (_, c) in self.member_certificates(group)? {
            let pinned = if c.account == own.account {
                Some(own.identity_key)
            } else {
                self.state
                    .trust
                    .get(&c.account)
                    .filter(|p| p.verified)
                    .map(|p| p.identity_key)
            };
            if let Some(pinned) = pinned
                && pinned != c.identity_key
            {
                return Err(Error::IdentityChanged {
                    account: c.account,
                    pinned,
                    presented: c.identity_key,
                });
            }
        }
        Ok(())
    }

    /// Runs the rule every other device will apply on the commit this
    /// device just made, so that it never sends one they refuse.
    pub(super) fn check_own_commit(&self, group_id: &GroupIdBytes, group: &MlsGroup) -> Result<()> {
        #[cfg(feature = "fuzzing")]
        if self.skip_own_checks {
            return Ok(());
        }
        if self.meta(group_id)?.kind != GroupKind::Group {
            return Ok(());
        }
        let staged = group
            .pending_commit()
            .ok_or(Error::State("no pending commit"))?;
        self.check_group_commit(group, group.own_leaf_index(), staged)
            .map(|_| ())
    }

    /// The rule of a group for a commit (`docs/wire.md` 7.4.3), from the
    /// group state before it. It must depend only on that state and the
    /// commit, never on this device's pins.
    pub(super) fn check_group_commit(
        &self,
        group: &MlsGroup,
        committer_index: LeafNodeIndex,
        staged: &StagedCommit,
    ) -> Result<CommitCheck> {
        let members = self.member_certificates(group)?;
        let by_index: BTreeMap<_, _> = members.iter().cloned().collect();
        let before =
            settings_in(group.extensions())?.ok_or_else(|| malformed("group", "no settings"))?;
        let committer = by_index
            .get(&committer_index)
            .ok_or_else(|| malformed("commit", "unknown committer"))?
            .clone();
        let is_admin = admins_present(&before, &members).contains(&Admin {
            account: committer.account.clone(),
            identity_key: committer.identity_key,
        });
        let need_admin = |what: &str| {
            if is_admin {
                Ok(())
            } else {
                Err(Error::NotAdmin(format!(
                    "{} is not an admin and cannot {what}",
                    committer.account
                )))
            }
        };
        let same_device = |old: &DeviceCertificate, leaf: &LeafNode| -> Result<()> {
            let new = certificate_of(leaf.credential(), leaf.signature_key().as_slice())?;
            if DeviceRef::from(&new) != DeviceRef::from(old) || new.identity_key != old.identity_key
            {
                return Err(Error::Membership(
                    "an update changed a device's identity".into(),
                ));
            }
            Ok(())
        };

        let mut new_pins = BTreeMap::new();
        let mut changes = BTreeSet::new();
        let mut added = Vec::new();
        let mut removed = BTreeMap::new();
        let mut settings = None;
        for queued in staged.queued_proposals() {
            match queued.proposal() {
                Proposal::Add(add) => {
                    if !is_timeless(add.key_package().life_time()) {
                        return Err(Error::Membership(
                            "a key package for a group must be valid at any time".into(),
                        ));
                    }
                    let leaf = add.key_package().leaf_node();
                    let cert = self.check_group_leaf(
                        leaf.credential(),
                        leaf.signature_key().as_slice(),
                        &mut new_pins,
                        &mut changes,
                    )?;
                    if !(cert.account == committer.account
                        && cert.identity_key == committer.identity_key)
                    {
                        need_admin("add another account's device")?;
                    }
                    added.push(cert);
                }
                Proposal::Remove(remove) => {
                    let cert = by_index
                        .get(&remove.removed())
                        .ok_or_else(|| malformed("commit", "removes an empty leaf"))?;
                    if cert.account != committer.account {
                        need_admin("remove another account's device")?;
                    }
                    removed.insert(remove.removed(), DeviceRef::from(cert));
                }
                Proposal::Update(update) => {
                    let Sender::Member(index) = *queued.sender() else {
                        return Err(malformed("commit", "update from a non-member"));
                    };
                    let old = by_index
                        .get(&index)
                        .ok_or_else(|| malformed("commit", "update from an empty leaf"))?;
                    same_device(old, update.leaf_node())?;
                }
                Proposal::GroupContextExtensions(gce) => {
                    need_admin("change the group's settings")?;
                    if settings.is_some() {
                        return Err(malformed("commit", "two settings changes"));
                    }
                    let new = settings_in(gce.extensions())?
                        .ok_or_else(|| malformed("commit", "a group keeps its settings"))?;
                    if new.creator != before.creator || new.admins != before.admins {
                        let creator_here =
                            members.iter().any(|(_, c)| same_admin(&before.creator, c));
                        if !(same_admin(&before.creator, &committer) || (!creator_here && is_admin))
                        {
                            return Err(Error::NotAdmin(
                                "only the creator names admins or hands the group over".into(),
                            ));
                        }
                    }
                    settings = Some(new);
                }
                _ => {
                    return Err(malformed(
                        "commit",
                        "a proposal type this core does not use",
                    ));
                }
            }
        }
        if let Some(leaf) = staged.update_path_leaf_node() {
            same_device(&committer, leaf)?;
        }
        check_tree(
            members
                .iter()
                .filter(|(i, _)| !removed.contains_key(i))
                .map(|(_, c)| c)
                .chain(added.iter()),
        )?;
        let mut added: Vec<DeviceRef> = added.iter().map(DeviceRef::from).collect();
        let mut removed: Vec<DeviceRef> = removed.into_values().collect();
        added.sort();
        removed.sort();
        Ok(CommitCheck {
            committer,
            added,
            removed,
            new_pins,
            identity_changes: changes.into_iter().collect(),
            settings,
        })
    }
}

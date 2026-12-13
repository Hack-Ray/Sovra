//! Per-group epoch and membership contracts (ADR-0004).

use std::collections::{BTreeMap, HashMap};

use sovra_protocol::{DeviceId, Epoch, GroupId};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeafKind {
    Member,
    Executor,
}

/// A registered MLS leaf. The caller resolves its kind from trusted registration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Leaf {
    pub device: DeviceId,
    pub kind: LeafKind,
}

#[derive(Clone, Copy, Debug)]
pub struct MembershipLimits {
    pub leaves: usize,
    pub executors: usize,
}

impl Default for MembershipLimits {
    fn default() -> Self {
        Self {
            leaves: 500,
            executors: 5,
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct MembershipChange<'a> {
    pub add: &'a [Leaf],
    pub remove: &'a [DeviceId],
}

#[derive(Debug, PartialEq, Eq)]
pub enum CommitError {
    Conflict { current: Epoch },
    UnknownGroup,
    AlreadyExists,
    NotAMember,
    InvalidMembershipChange,
    LeafLimitExceeded,
    ExecutorLimitExceeded,
    EpochExhausted,
    Storage,
}

pub trait Sequencer {
    fn create_group(&mut self, group: GroupId, leaves: &[Leaf]) -> Result<(), CommitError>;

    /// Accept a commit from an authenticated sender. The caller must validate
    /// the registered leaves before passing changes from the cleartext header.
    fn accept_commit(
        &mut self,
        group: GroupId,
        seen: Epoch,
        sender: DeviceId,
        change: MembershipChange<'_>,
    ) -> Result<Epoch, CommitError>;

    /// Verify the sender and derive the recipients from the stored group roster.
    fn recipients(
        &mut self,
        group: GroupId,
        sender: DeviceId,
    ) -> Result<Vec<DeviceId>, CommitError>;
}

#[derive(Clone, Debug, Default)]
pub struct Membership(BTreeMap<DeviceId, LeafKind>);

impl Membership {
    pub fn from_leaves(leaves: &[Leaf], limits: MembershipLimits) -> Result<Self, CommitError> {
        Self::default().with_change(
            MembershipChange {
                add: leaves,
                remove: &[],
            },
            limits,
        )
    }

    fn with_change(
        &self,
        change: MembershipChange<'_>,
        limits: MembershipLimits,
    ) -> Result<Self, CommitError> {
        let mut updated = self.clone();
        for leaf in change.remove {
            if updated.0.remove(leaf).is_none() {
                return Err(CommitError::InvalidMembershipChange);
            }
        }
        for leaf in change.add {
            if self.0.contains_key(&leaf.device)
                || updated.0.insert(leaf.device, leaf.kind).is_some()
            {
                return Err(CommitError::InvalidMembershipChange);
            }
        }
        if updated.0.len() > limits.leaves {
            return Err(CommitError::LeafLimitExceeded);
        }
        let executors = updated
            .0
            .values()
            .filter(|&&kind| kind == LeafKind::Executor);
        if executors.count() > limits.executors {
            return Err(CommitError::ExecutorLimitExceeded);
        }
        Ok(updated)
    }

    pub fn from_stored(leaves: impl IntoIterator<Item = Leaf>) -> Self {
        Self(
            leaves
                .into_iter()
                .map(|leaf| (leaf.device, leaf.kind))
                .collect(),
        )
    }

    pub fn recipients(&self, sender: DeviceId) -> Result<Vec<DeviceId>, CommitError> {
        self.require_member(sender)?;
        Ok(self.0.keys().copied().collect())
    }

    pub fn accept(
        &self,
        current: Epoch,
        seen: Epoch,
        sender: DeviceId,
        change: MembershipChange<'_>,
        limits: MembershipLimits,
    ) -> Result<(Epoch, Self), CommitError> {
        self.require_member(sender)?;
        if current != seen {
            return Err(CommitError::Conflict { current });
        }
        // Epochs are stored as nonnegative SQLite signed integers.
        let next = i64::try_from(current.0)
            .ok()
            .and_then(|value| value.checked_add(1))
            .ok_or(CommitError::EpochExhausted)?;
        Ok((Epoch(next as u64), self.with_change(change, limits)?))
    }

    fn require_member(&self, sender: DeviceId) -> Result<(), CommitError> {
        if self.0.contains_key(&sender) {
            Ok(())
        } else {
            Err(CommitError::NotAMember)
        }
    }
}

#[derive(Debug, Default)]
pub struct InMemorySequencer {
    groups: HashMap<GroupId, (Epoch, Membership)>,
    limits: MembershipLimits,
}

impl InMemorySequencer {
    pub fn new(limits: MembershipLimits) -> Self {
        Self {
            limits,
            ..Self::default()
        }
    }
}

impl Sequencer for InMemorySequencer {
    fn create_group(&mut self, group: GroupId, leaves: &[Leaf]) -> Result<(), CommitError> {
        let std::collections::hash_map::Entry::Vacant(entry) = self.groups.entry(group) else {
            return Err(CommitError::AlreadyExists);
        };
        entry.insert((Epoch(0), Membership::from_leaves(leaves, self.limits)?));
        Ok(())
    }

    fn accept_commit(
        &mut self,
        group: GroupId,
        seen: Epoch,
        sender: DeviceId,
        change: MembershipChange<'_>,
    ) -> Result<Epoch, CommitError> {
        let (epoch, membership) = self
            .groups
            .get_mut(&group)
            .ok_or(CommitError::UnknownGroup)?;
        let (next, updated) = membership.accept(*epoch, seen, sender, change, self.limits)?;
        *epoch = next;
        *membership = updated;
        Ok(next)
    }

    fn recipients(
        &mut self,
        group: GroupId,
        sender: DeviceId,
    ) -> Result<Vec<DeviceId>, CommitError> {
        let (_, membership) = self.groups.get(&group).ok_or(CommitError::UnknownGroup)?;
        membership.recipients(sender)
    }
}

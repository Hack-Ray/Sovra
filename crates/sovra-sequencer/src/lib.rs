//! Per-group epoch and membership contracts (ADR-0004).

use std::collections::{BTreeMap, HashMap};

use sovra_protocol::{DeviceId, Epoch, GroupId};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeafKind {
    Member,
    Executor,
}

/// A leaf resolved through the trusted device registry.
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
    pub add: &'a [DeviceId],
    pub remove: &'a [DeviceId],
}

#[derive(Debug, PartialEq, Eq)]
pub enum CommitError {
    Conflict {
        current: Epoch,
    },
    UnknownGroup,
    AlreadyExists,
    NotAMember,
    InvalidMembershipChange,
    InvalidInitialMembership,
    UnregisteredLeaf,
    /// The sender is still on the roster but no longer registered, as after a
    /// revocation. Another member has to remove it.
    UnregisteredSender,
    LeafLimitExceeded,
    ExecutorLimitExceeded,
    EpochExhausted,
    Storage,
}

pub trait Sequencer {
    fn create_group(
        &mut self,
        group: GroupId,
        creator: DeviceId,
        leaves: &[DeviceId],
    ) -> Result<(), CommitError>;

    /// Accept a commit from an authenticated sender. Resolve added device IDs
    /// through the registry as part of the same operation.
    fn accept_commit(
        &mut self,
        group: GroupId,
        seen: Epoch,
        sender: DeviceId,
        change: MembershipChange<'_>,
    ) -> Result<Epoch, CommitError>;

    /// Resolve application-message recipients from registered devices on the roster.
    fn recipients(
        &mut self,
        group: GroupId,
        sender: DeviceId,
    ) -> Result<Vec<DeviceId>, CommitError>;

    /// The latest epoch this sequencer has accepted for the group.
    fn epoch(&mut self, group: GroupId) -> Result<Epoch, CommitError>;
}

#[derive(Clone, Debug, Default)]
pub struct Membership {
    leaves: BTreeMap<DeviceId, LeafKind>,
    /// Deactivated devices still in the MLS tree. They no longer send or
    /// receive; a member's commit removes them.
    departing: BTreeMap<DeviceId, LeafKind>,
}

impl Membership {
    pub fn from_leaves(
        creator: DeviceId,
        leaves: &[Leaf],
        limits: MembershipLimits,
    ) -> Result<Self, CommitError> {
        if !leaves.iter().any(|leaf| leaf.device == creator) {
            return Err(CommitError::InvalidInitialMembership);
        }
        Self::default().with_change(leaves, &[], limits)
    }

    pub fn with_change(
        &self,
        add: &[Leaf],
        remove: &[DeviceId],
        limits: MembershipLimits,
    ) -> Result<Self, CommitError> {
        let mut updated = self.clone();
        for leaf in remove {
            if updated.leaves.remove(leaf).is_none() && updated.departing.remove(leaf).is_none() {
                return Err(CommitError::InvalidMembershipChange);
            }
        }
        for leaf in add {
            if self.leaves.contains_key(&leaf.device)
                || self.departing.contains_key(&leaf.device)
                || updated.leaves.insert(leaf.device, leaf.kind).is_some()
            {
                return Err(CommitError::InvalidMembershipChange);
            }
        }
        if updated.len() > self.len() && updated.len() > limits.leaves {
            return Err(CommitError::LeafLimitExceeded);
        }
        let executors = updated.executor_count();
        if executors > limits.executors && executors > self.executor_count() {
            return Err(CommitError::ExecutorLimitExceeded);
        }
        Ok(updated)
    }

    /// Leaves in the MLS tree, including departing ones.
    fn len(&self) -> usize {
        self.leaves.len() + self.departing.len()
    }

    fn executor_count(&self) -> usize {
        self.leaves
            .values()
            .chain(self.departing.values())
            .filter(|&&kind| kind == LeafKind::Executor)
            .count()
    }

    pub fn from_stored(
        leaves: impl IntoIterator<Item = Leaf>,
        departing: impl IntoIterator<Item = Leaf>,
    ) -> Self {
        fn collect(leaves: impl IntoIterator<Item = Leaf>) -> BTreeMap<DeviceId, LeafKind> {
            leaves
                .into_iter()
                .map(|leaf| (leaf.device, leaf.kind))
                .collect()
        }
        Self {
            leaves: collect(leaves),
            departing: collect(departing),
        }
    }

    /// Take a deactivated device off the roster and leave its MLS leaf for a
    /// member to remove.
    fn depart(&mut self, device: DeviceId) {
        if let Some(kind) = self.leaves.remove(&device) {
            self.departing.insert(device, kind);
        }
    }

    pub fn contains(&self, device: DeviceId) -> bool {
        self.leaves.contains_key(&device)
    }

    pub fn recipients(&self, sender: DeviceId) -> Result<Vec<DeviceId>, CommitError> {
        self.require_member(sender)?;
        Ok(self
            .leaves
            .keys()
            .copied()
            .filter(|device| *device != sender)
            .collect())
    }

    pub fn next_epoch(
        &self,
        current: Epoch,
        seen: Epoch,
        sender: DeviceId,
    ) -> Result<Epoch, CommitError> {
        self.require_member(sender)?;
        if current != seen {
            return Err(CommitError::Conflict { current });
        }
        // Epochs are stored as nonnegative SQLite signed integers.
        let next = i64::try_from(current.0)
            .ok()
            .and_then(|value| value.checked_add(1))
            .ok_or(CommitError::EpochExhausted)?;
        Ok(Epoch(next as u64))
    }

    fn require_member(&self, sender: DeviceId) -> Result<(), CommitError> {
        if self.leaves.contains_key(&sender) {
            Ok(())
        } else {
            Err(CommitError::NotAMember)
        }
    }
}

#[derive(Debug, Default)]
pub struct InMemorySequencer {
    groups: HashMap<GroupId, (Epoch, Membership)>,
    registry: HashMap<DeviceId, LeafKind>,
    limits: MembershipLimits,
}

impl InMemorySequencer {
    pub fn new(limits: MembershipLimits, registered: impl IntoIterator<Item = Leaf>) -> Self {
        Self {
            limits,
            registry: registered
                .into_iter()
                .map(|leaf| (leaf.device, leaf.kind))
                .collect(),
            ..Self::default()
        }
    }

    /// Drop a device from the registry. Rosters change only through a commit.
    pub fn retire(&mut self, device: DeviceId) {
        self.registry.remove(&device);
    }

    /// Drop a deactivated device from the registry and every roster. Commits
    /// may still name it as removed.
    pub fn deactivate(&mut self, device: DeviceId) {
        self.retire(device);
        for (_, membership) in self.groups.values_mut() {
            membership.depart(device);
        }
    }
}

impl Sequencer for InMemorySequencer {
    fn create_group(
        &mut self,
        group: GroupId,
        creator: DeviceId,
        leaves: &[DeviceId],
    ) -> Result<(), CommitError> {
        let std::collections::hash_map::Entry::Vacant(entry) = self.groups.entry(group) else {
            return Err(CommitError::AlreadyExists);
        };
        let leaves = resolve(&self.registry, leaves)?;
        entry.insert((
            Epoch(0),
            Membership::from_leaves(creator, &leaves, self.limits)?,
        ));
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
        if membership.contains(sender) && !self.registry.contains_key(&sender) {
            return Err(CommitError::UnregisteredSender);
        }
        let next = membership.next_epoch(*epoch, seen, sender)?;
        let add = resolve(&self.registry, change.add)?;
        let updated = membership.with_change(&add, change.remove, self.limits)?;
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
        let mut recipients = membership.recipients(sender)?;
        if !self.registry.contains_key(&sender) {
            return Err(CommitError::UnregisteredSender);
        }
        recipients.retain(|device| self.registry.contains_key(device));
        Ok(recipients)
    }

    fn epoch(&mut self, group: GroupId) -> Result<Epoch, CommitError> {
        self.groups
            .get(&group)
            .map(|(epoch, _)| *epoch)
            .ok_or(CommitError::UnknownGroup)
    }
}

fn resolve(
    registry: &HashMap<DeviceId, LeafKind>,
    devices: &[DeviceId],
) -> Result<Vec<Leaf>, CommitError> {
    devices
        .iter()
        .map(|&device| {
            let kind = *registry.get(&device).ok_or(CommitError::UnregisteredLeaf)?;
            Ok(Leaf { device, kind })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: DeviceId = DeviceId(1);
    const B: DeviceId = DeviceId(2);
    const C: DeviceId = DeviceId(3);
    const GROUP: GroupId = GroupId(1);

    #[test]
    fn lowered_limits_allow_key_updates_removals_and_equal_count_replacements() {
        let registry = [
            Leaf {
                device: A,
                kind: LeafKind::Member,
            },
            Leaf {
                device: B,
                kind: LeafKind::Executor,
            },
            Leaf {
                device: C,
                kind: LeafKind::Executor,
            },
        ];
        let mut sequencer = InMemorySequencer::new(MembershipLimits::default(), registry);
        sequencer.create_group(GROUP, A, &[A, B]).unwrap();
        sequencer.limits = MembershipLimits {
            leaves: 1,
            executors: 0,
        };
        assert_eq!(
            sequencer.accept_commit(GROUP, Epoch(0), A, MembershipChange::default()),
            Ok(Epoch(1))
        );
        assert_eq!(
            sequencer.accept_commit(
                GROUP,
                Epoch(1),
                A,
                MembershipChange {
                    add: &[C],
                    remove: &[B]
                }
            ),
            Ok(Epoch(2))
        );
        assert_eq!(
            sequencer.accept_commit(
                GROUP,
                Epoch(2),
                A,
                MembershipChange {
                    add: &[],
                    remove: &[C]
                }
            ),
            Ok(Epoch(3))
        );
        assert_eq!(sequencer.recipients(GROUP, A), Ok(vec![]));
    }

    #[test]
    fn a_retired_device_cannot_send_or_receive_but_can_be_removed() {
        let registry = [A, B, C].map(|device| Leaf {
            device,
            kind: LeafKind::Member,
        });
        let mut sequencer = InMemorySequencer::new(MembershipLimits::default(), registry);
        sequencer.create_group(GROUP, A, &[A, B, C]).unwrap();
        assert_eq!(sequencer.recipients(GROUP, A), Ok(vec![B, C]));
        sequencer.retire(B);
        assert_eq!(
            sequencer.recipients(GROUP, B),
            Err(CommitError::UnregisteredSender)
        );
        assert_eq!(sequencer.recipients(GROUP, A), Ok(vec![C]));
        for seen in [Epoch(0), Epoch(7)] {
            assert_eq!(
                sequencer.accept_commit(GROUP, seen, B, MembershipChange::default()),
                Err(CommitError::UnregisteredSender)
            );
        }
        assert_eq!(
            sequencer.accept_commit(
                GROUP,
                Epoch(0),
                A,
                MembershipChange {
                    add: &[],
                    remove: &[B]
                }
            ),
            Ok(Epoch(1))
        );
        assert_eq!(sequencer.recipients(GROUP, B), Err(CommitError::NotAMember));
    }

    #[test]
    fn executor_growth_is_rejected_even_when_the_total_is_unchanged() {
        let membership = Membership::from_stored(
            [
                Leaf {
                    device: A,
                    kind: LeafKind::Member,
                },
                Leaf {
                    device: B,
                    kind: LeafKind::Executor,
                },
            ],
            [],
        );
        assert_eq!(
            membership
                .with_change(
                    &[Leaf {
                        device: C,
                        kind: LeafKind::Executor
                    }],
                    &[A],
                    MembershipLimits {
                        leaves: 1,
                        executors: 1
                    }
                )
                .unwrap_err(),
            CommitError::ExecutorLimitExceeded
        );
    }
}

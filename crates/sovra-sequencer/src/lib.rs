//! Per-group epoch sequencer (docs/adr/0004).
//!
//! Exactly one commit is accepted per group per epoch; the rest get
//! `Conflict` (HTTP 409) and the client resyncs. In SQL this is
//! `UPDATE groups SET epoch = epoch + 1 WHERE id = ? AND epoch = ?`.

use std::collections::HashMap;

use sovra_protocol::{Epoch, GroupId};

#[derive(Debug, PartialEq, Eq)]
pub enum CommitError {
    /// Another commit already advanced this epoch.
    Conflict {
        current: Epoch,
    },
    UnknownGroup,
}

pub trait Sequencer {
    /// Accept a commit made at `seen`; returns the new epoch.
    fn accept_commit(&mut self, group: GroupId, seen: Epoch) -> Result<Epoch, CommitError>;
}

/// In-memory reference implementation, used as the behavioural spec in tests.
#[derive(Debug, Default)]
pub struct InMemorySequencer {
    epochs: HashMap<GroupId, Epoch>,
}

impl InMemorySequencer {
    pub fn create_group(&mut self, group: GroupId) {
        self.epochs.entry(group).or_insert(Epoch(0));
    }
}

impl Sequencer for InMemorySequencer {
    fn accept_commit(&mut self, group: GroupId, seen: Epoch) -> Result<Epoch, CommitError> {
        let current = self
            .epochs
            .get_mut(&group)
            .ok_or(CommitError::UnknownGroup)?;
        if *current != seen {
            return Err(CommitError::Conflict { current: *current });
        }
        current.0 += 1;
        Ok(*current)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_one_commit_per_epoch() {
        let mut s = InMemorySequencer::default();
        let g = GroupId(1);
        s.create_group(g);
        assert_eq!(s.accept_commit(g, Epoch(0)), Ok(Epoch(1)));
        assert_eq!(
            s.accept_commit(g, Epoch(0)),
            Err(CommitError::Conflict { current: Epoch(1) })
        );
        assert_eq!(s.accept_commit(g, Epoch(1)), Ok(Epoch(2)));
    }

    #[test]
    fn unknown_group_is_rejected() {
        let mut s = InMemorySequencer::default();
        assert_eq!(
            s.accept_commit(GroupId(9), Epoch(0)),
            Err(CommitError::UnknownGroup)
        );
    }
}

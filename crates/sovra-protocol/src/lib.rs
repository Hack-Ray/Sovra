//! Types shared by the server and clients.
//!
//! The server only ever sees ciphertext: nothing in this crate carries a key or
//! plaintext (AGENTS.md invariant 1).

/// Opaque identifier of one MLS leaf (a persona's device, an agent, or an executor).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DeviceId(pub u128);

/// Opaque group identifier. One-to-one chats are two-member groups.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct GroupId(pub u128);

/// Opaque task identifier; also the idempotency root for external side effects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TaskId(pub u128);

/// Client-generated message id, used to de-duplicate resends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MessageId(pub u128);

/// MLS epoch of a group.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Epoch(pub u64);

/// Position in a group's ordered log. Each device keeps a cursor into it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Seq(pub u64);

/// What kind of payload an envelope carries. Handshake messages are stored
/// apart from application messages and are never evicted by size caps
/// (AGENTS.md invariant 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeKind {
    /// MLS commit, proposal or Welcome.
    Handshake,
    /// Encrypted application message (text, control, reminder, ...).
    Application,
}

/// An encrypted unit the server relays. `ciphertext` is opaque to the server.
/// `Debug` prints only the ciphertext length (AGENTS.md invariant 2).
#[derive(Clone, PartialEq, Eq)]
pub struct Envelope {
    pub id: MessageId,
    pub group: GroupId,
    pub sender: DeviceId,
    pub kind: EnvelopeKind,
    /// Epoch the sender was in; the sequencer checks it for handshakes.
    pub epoch: Epoch,
    pub ciphertext: Vec<u8>,
}

impl std::fmt::Debug for Envelope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Envelope")
            .field("id", &self.id)
            .field("group", &self.group)
            .field("sender", &self.sender)
            .field("kind", &self.kind)
            .field("epoch", &self.epoch)
            .field("ciphertext_len", &self.ciphertext.len())
            .finish()
    }
}

/// Idempotency key for one external side effect of a task (AGENTS.md invariant 7).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IdempotencyKey {
    pub task: TaskId,
    pub step: String,
}

impl IdempotencyKey {
    /// Branch name used for the pull request a task opens.
    pub fn pr_branch(&self) -> String {
        format!("sovra/{:032x}/{}", self.task.0, self.step)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pr_branch_is_stable_for_same_key() {
        let key = IdempotencyKey {
            task: TaskId(42),
            step: "fix".into(),
        };
        assert_eq!(key.pr_branch(), key.clone().pr_branch());
        assert!(key.pr_branch().starts_with("sovra/"));
    }

    #[test]
    fn envelope_debug_omits_ciphertext() {
        let envelope = Envelope {
            id: MessageId(1),
            group: GroupId(2),
            sender: DeviceId(3),
            kind: EnvelopeKind::Application,
            epoch: Epoch(4),
            ciphertext: vec![0xAB; 3],
        };
        let debug = format!("{envelope:?}");
        assert!(debug.contains("ciphertext_len: 3"));
        assert!(!debug.contains("171"));
    }
}

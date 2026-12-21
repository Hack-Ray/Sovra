use rusqlite::Connection;
use sovra_protocol::{DeviceId, Epoch, GroupId};
use sovra_sequencer::{
    CommitError, InMemorySequencer, Leaf, LeafKind, MembershipChange, MembershipLimits, Sequencer,
};
use sovra_sequencer_sqlite::{
    depart_groups, departing_leaves, provision_registered_leaf, retire_registered_leaf,
    SqliteSequencer, DEPARTING_SCHEMA, REGISTRY_SCHEMA, SCHEMA,
};

const A: DeviceId = DeviceId(1);
const B: DeviceId = DeviceId(2);
const C: DeviceId = DeviceId(3);
const D: DeviceId = DeviceId(4);
const UNREGISTERED: DeviceId = DeviceId(5);
const GROUP: GroupId = GroupId(1);
const LIMITS: MembershipLimits = MembershipLimits {
    leaves: 3,
    executors: 1,
};
const REGISTERED: [Leaf; 4] = [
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
    Leaf {
        device: D,
        kind: LeafKind::Member,
    },
];

#[test]
fn memory_contract() {
    verify_contract(InMemorySequencer::new(LIMITS, REGISTERED));
}

#[test]
fn sqlite_contract() {
    let connection = Connection::open_in_memory().unwrap();
    connection.execute_batch(SCHEMA).unwrap();
    connection.execute_batch(REGISTRY_SCHEMA).unwrap();
    connection.execute_batch(DEPARTING_SCHEMA).unwrap();
    for leaf in REGISTERED {
        provision_registered_leaf(&connection, leaf).unwrap();
    }
    verify_contract(SqliteSequencer::new(connection, LIMITS).unwrap());
}

fn verify_contract(mut sequencer: impl Sequencer) {
    assert_eq!(
        sequencer.recipients(GROUP, A),
        Err(CommitError::UnknownGroup)
    );
    assert_eq!(
        sequencer.create_group(GROUP, A, &[]),
        Err(CommitError::InvalidInitialMembership)
    );
    assert_eq!(
        sequencer.create_group(GROUP, A, &[B]),
        Err(CommitError::InvalidInitialMembership)
    );
    assert_eq!(
        sequencer.create_group(GROUP, A, &[A, UNREGISTERED]),
        Err(CommitError::UnregisteredLeaf)
    );
    assert_eq!(
        sequencer.create_group(GROUP, A, &[A, B, C, D]),
        Err(CommitError::LeafLimitExceeded)
    );
    assert_eq!(
        sequencer.create_group(GROUP, A, &[A, B, C]),
        Err(CommitError::ExecutorLimitExceeded)
    );
    assert_eq!(
        sequencer.create_group(GROUP, A, &[A, A]),
        Err(CommitError::InvalidMembershipChange)
    );
    assert_eq!(sequencer.create_group(GROUP, A, &[A, B]), Ok(()));
    assert_eq!(
        sequencer.create_group(GROUP, A, &[A, D]),
        Err(CommitError::AlreadyExists)
    );

    assert_eq!(
        sequencer.accept_commit(GROUP, Epoch(0), C, MembershipChange::default()),
        Err(CommitError::NotAMember)
    );
    assert_eq!(
        sequencer.accept_commit(
            GROUP,
            Epoch(0),
            A,
            MembershipChange {
                add: &[A],
                remove: &[]
            }
        ),
        Err(CommitError::InvalidMembershipChange)
    );
    assert_eq!(
        sequencer.accept_commit(
            GROUP,
            Epoch(0),
            A,
            MembershipChange {
                add: &[D, D],
                remove: &[]
            }
        ),
        Err(CommitError::InvalidMembershipChange)
    );
    assert_eq!(
        sequencer.accept_commit(
            GROUP,
            Epoch(0),
            A,
            MembershipChange {
                add: &[],
                remove: &[D]
            }
        ),
        Err(CommitError::InvalidMembershipChange)
    );
    assert_eq!(
        sequencer.accept_commit(
            GROUP,
            Epoch(0),
            A,
            MembershipChange {
                add: &[C],
                remove: &[]
            }
        ),
        Err(CommitError::ExecutorLimitExceeded)
    );
    assert_eq!(
        sequencer.accept_commit(
            GROUP,
            Epoch(0),
            A,
            MembershipChange {
                add: &[UNREGISTERED],
                remove: &[B]
            }
        ),
        Err(CommitError::UnregisteredLeaf)
    );
    assert_eq!(sequencer.recipients(GROUP, A), Ok(vec![B]));

    assert_eq!(
        sequencer.accept_commit(
            GROUP,
            Epoch(0),
            A,
            MembershipChange {
                add: &[C],
                remove: &[B]
            }
        ),
        Ok(Epoch(1))
    );
    assert_eq!(sequencer.recipients(GROUP, A), Ok(vec![C]));
    assert_eq!(sequencer.recipients(GROUP, C), Ok(vec![A]));
    assert_eq!(sequencer.recipients(GROUP, B), Err(CommitError::NotAMember));
}

#[test]
fn a_deactivated_device_leaves_the_roster_and_a_commit_still_removes_it() {
    let mut memory = InMemorySequencer::new(LIMITS, REGISTERED);
    memory.create_group(GROUP, A, &[A, B, D]).unwrap();
    memory.deactivate(B);
    verify_departed(memory);

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("metadata.sqlite");
    let connection = Connection::open(&path).unwrap();
    for schema in [SCHEMA, REGISTRY_SCHEMA, DEPARTING_SCHEMA] {
        connection.execute_batch(schema).unwrap();
    }
    for leaf in REGISTERED {
        provision_registered_leaf(&connection, leaf).unwrap();
    }
    let mut sqlite = SqliteSequencer::new(connection, LIMITS).unwrap();
    sqlite.create_group(GROUP, A, &[A, B, D]).unwrap();
    let metadata = Connection::open(&path).unwrap();
    retire_registered_leaf(&metadata, B).unwrap();
    depart_groups(&metadata, B).unwrap();
    assert_eq!(departing_leaves(&metadata, A), Ok(vec![(GROUP, B)]));
    assert_eq!(departing_leaves(&metadata, C), Ok(vec![]));
    verify_departed(sqlite);
    assert_eq!(departing_leaves(&metadata, A), Ok(vec![]));
}

/// B, an executor, was deactivated in a full group of A, B and D.
fn verify_departed(mut sequencer: impl Sequencer) {
    let change = |add, remove| MembershipChange { add, remove };
    assert_eq!(sequencer.recipients(GROUP, A), Ok(vec![D]));
    assert_eq!(sequencer.recipients(GROUP, B), Err(CommitError::NotAMember));
    assert_eq!(
        sequencer.accept_commit(GROUP, Epoch(0), B, MembershipChange::default()),
        Err(CommitError::NotAMember)
    );
    // The leaf still counts toward the limits until a commit removes it.
    assert_eq!(
        sequencer.accept_commit(GROUP, Epoch(0), A, change(&[C], &[])),
        Err(CommitError::LeafLimitExceeded)
    );
    assert_eq!(
        sequencer.accept_commit(GROUP, Epoch(0), A, change(&[], &[])),
        Ok(Epoch(1))
    );
    assert_eq!(
        sequencer.accept_commit(GROUP, Epoch(1), A, change(&[C], &[B])),
        Ok(Epoch(2))
    );
    assert_eq!(
        sequencer.accept_commit(GROUP, Epoch(2), A, change(&[], &[B])),
        Err(CommitError::InvalidMembershipChange)
    );
    assert_eq!(sequencer.recipients(GROUP, A), Ok(vec![C, D]));
}

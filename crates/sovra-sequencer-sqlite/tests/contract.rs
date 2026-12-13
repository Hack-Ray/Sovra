use rusqlite::Connection;
use sovra_protocol::{DeviceId, Epoch, GroupId};
use sovra_sequencer::{
    CommitError, InMemorySequencer, Leaf, LeafKind, MembershipChange, MembershipLimits, Sequencer,
};
use sovra_sequencer_sqlite::{provision_registered_leaf, SqliteSequencer, REGISTRY_SCHEMA, SCHEMA};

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

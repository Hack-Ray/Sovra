use std::{
    sync::{Arc, Barrier},
    thread,
};

use rusqlite::Connection;
use sovra_protocol::{DeviceId, Epoch, GroupId};
use sovra_sequencer::{CommitError, Leaf, LeafKind, MembershipChange, MembershipLimits, Sequencer};
use sovra_sequencer_sqlite::{
    provision_registered_leaf, SqliteSequencer, DEPARTING_SCHEMA, REGISTRY_SCHEMA, SCHEMA,
};

const GROUP: GroupId = GroupId(u128::MAX);
const SENDER: DeviceId = DeviceId(1);

fn member(id: u128) -> Leaf {
    Leaf {
        device: DeviceId(id),
        kind: LeafKind::Member,
    }
}

#[test]
fn concurrent_writers_at_one_epoch_accept_exactly_one_roster() {
    const WRITERS: usize = 8;

    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("metadata.sqlite");
    let connection = Connection::open(&db).unwrap();
    connection
        .pragma_update(None, "journal_mode", "WAL")
        .unwrap();
    install_schema(&connection);
    for id in 1..=1 + WRITERS as u128 {
        provision_registered_leaf(&connection, member(id)).unwrap();
    }
    let mut readback = SqliteSequencer::new(connection, MembershipLimits::default()).unwrap();
    readback.create_group(GROUP, SENDER, &[SENDER]).unwrap();

    let barrier = Arc::new(Barrier::new(WRITERS));
    let writers = (2..2 + WRITERS as u128)
        .map(|id| {
            let connection = Connection::open(&db).unwrap();
            let barrier = barrier.clone();
            thread::spawn(move || {
                let mut sequencer =
                    SqliteSequencer::new(connection, MembershipLimits::default()).unwrap();
                let added = member(id);
                barrier.wait();
                let result = sequencer.accept_commit(
                    GROUP,
                    Epoch(0),
                    SENDER,
                    MembershipChange {
                        add: &[added.device],
                        remove: &[],
                    },
                );
                (added.device, result)
            })
        })
        .collect::<Vec<_>>();

    let mut winners = Vec::new();
    for writer in writers {
        let (device, result) = writer.join().unwrap();
        if result == Ok(Epoch(1)) {
            winners.push(device);
        } else {
            assert_eq!(result, Err(CommitError::Conflict { current: Epoch(1) }));
        }
    }
    assert_eq!(winners.len(), 1);
    drop(readback);
    let connection = Connection::open(&db).unwrap();
    let mut readback = SqliteSequencer::new(connection, MembershipLimits::default()).unwrap();
    assert_eq!(readback.recipients(GROUP, SENDER), Ok(vec![winners[0]]));
}

#[test]
fn failed_leaf_insert_rolls_back_epoch_and_prior_leaf_delete() {
    let connection = Connection::open_in_memory().unwrap();
    install_schema(&connection);
    connection
        .execute_batch(
            "CREATE TRIGGER reject_leaf BEFORE INSERT ON group_leaves
         WHEN NEW.device_id = X'00000000000000000000000000000003'
         BEGIN SELECT RAISE(ABORT, 'test failure'); END;",
        )
        .unwrap();
    for id in 1..=3 {
        provision_registered_leaf(&connection, member(id)).unwrap();
    }
    let mut sequencer = SqliteSequencer::new(connection, MembershipLimits::default()).unwrap();
    sequencer
        .create_group(GROUP, SENDER, &[SENDER, DeviceId(2)])
        .unwrap();

    assert_eq!(
        sequencer.accept_commit(
            GROUP,
            Epoch(0),
            SENDER,
            MembershipChange {
                add: &[DeviceId(3)],
                remove: &[DeviceId(2)],
            }
        ),
        Err(CommitError::Storage),
    );
    assert_eq!(sequencer.recipients(GROUP, DeviceId(2)), Ok(vec![SENDER]));
    assert_eq!(
        sequencer.accept_commit(GROUP, Epoch(0), SENDER, MembershipChange::default()),
        Ok(Epoch(1)),
    );
}

#[test]
fn epoch_does_not_overflow_sqlite_integer() {
    let connection = Connection::open_in_memory().unwrap();
    install_schema(&connection);
    provision_registered_leaf(&connection, member(SENDER.0)).unwrap();
    connection
        .execute(
            "INSERT INTO groups VALUES (?1, ?2)",
            rusqlite::params![GROUP.0.to_be_bytes(), i64::MAX],
        )
        .unwrap();
    connection
        .execute(
            "INSERT INTO group_leaves VALUES (?1, ?2, 0)",
            rusqlite::params![GROUP.0.to_be_bytes(), SENDER.0.to_be_bytes()],
        )
        .unwrap();
    let mut sequencer = SqliteSequencer::new(connection, MembershipLimits::default()).unwrap();

    assert_eq!(
        sequencer.accept_commit(
            GROUP,
            Epoch(i64::MAX as u64),
            SENDER,
            MembershipChange::default()
        ),
        Err(CommitError::EpochExhausted),
    );
}

fn install_schema(connection: &Connection) {
    connection.execute_batch(SCHEMA).unwrap();
    connection.execute_batch(REGISTRY_SCHEMA).unwrap();
    connection.execute_batch(DEPARTING_SCHEMA).unwrap();
}

#[test]
fn open_group_keeps_working_after_configuration_shrinks() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("metadata.sqlite");
    let connection = Connection::open(&db).unwrap();
    install_schema(&connection);
    provision_registered_leaf(&connection, member(1)).unwrap();
    let executor = |id| Leaf {
        device: DeviceId(id),
        kind: LeafKind::Executor,
    };
    provision_registered_leaf(&connection, executor(2)).unwrap();
    provision_registered_leaf(&connection, executor(3)).unwrap();
    assert_eq!(
        provision_registered_leaf(&connection, member(3)),
        Err(CommitError::AlreadyExists)
    );
    let mut original = SqliteSequencer::new(connection, MembershipLimits::default()).unwrap();
    original
        .create_group(GROUP, SENDER, &[SENDER, DeviceId(2)])
        .unwrap();
    drop(original);

    let connection = Connection::open(&db).unwrap();
    let mut lowered = SqliteSequencer::new(
        connection,
        MembershipLimits {
            leaves: 1,
            executors: 0,
        },
    )
    .unwrap();
    assert_eq!(
        lowered.accept_commit(
            GROUP,
            Epoch(0),
            SENDER,
            MembershipChange {
                add: &[DeviceId(3)],
                remove: &[]
            }
        ),
        Err(CommitError::LeafLimitExceeded)
    );
    assert_eq!(
        lowered.accept_commit(GROUP, Epoch(0), SENDER, MembershipChange::default()),
        Ok(Epoch(1))
    );
    assert_eq!(
        lowered.accept_commit(
            GROUP,
            Epoch(1),
            SENDER,
            MembershipChange {
                add: &[DeviceId(3)],
                remove: &[DeviceId(2)]
            }
        ),
        Ok(Epoch(2))
    );
    assert_eq!(
        lowered.accept_commit(
            GROUP,
            Epoch(2),
            SENDER,
            MembershipChange {
                add: &[],
                remove: &[DeviceId(3)]
            }
        ),
        Ok(Epoch(3))
    );
    assert_eq!(lowered.recipients(GROUP, SENDER), Ok(vec![]));
}

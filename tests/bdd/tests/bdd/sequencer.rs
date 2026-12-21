use std::{collections::BTreeMap, sync::Barrier, thread};

use cucumber::{given, then, when};
use rusqlite::Connection;
use sovra_protocol::{DeviceId, Epoch, GroupId};
use sovra_sequencer::{
    CommitError, InMemorySequencer, Leaf, LeafKind, MembershipChange, MembershipLimits, Sequencer,
};
use sovra_sequencer_sqlite::{
    provision_registered_leaf, SqliteSequencer, DEPARTING_SCHEMA, REGISTRY_SCHEMA, SCHEMA,
};

#[derive(cucumber::World, Default)]
pub struct ScenarioWorld {
    pub(crate) directory: crate::device_directory::Fixture,
    sequencer: Option<Box<dyn Sequencer>>,
    group: Option<GroupId>,
    commits: BTreeMap<(char, Epoch), Result<Epoch, CommitError>>,
    concurrent_connections: Option<[SqliteSequencer; 2]>,
    metadata_dir: Option<tempfile::TempDir>,
}

impl std::fmt::Debug for ScenarioWorld {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ScenarioWorld")
            .field("group", &self.group)
            .field("commits", &self.commits)
            .finish_non_exhaustive()
    }
}

impl ScenarioWorld {
    fn backend(&mut self) -> &mut dyn Sequencer {
        self.sequencer
            .as_deref_mut()
            .expect("scenario must set the sequencer")
    }

    fn group(&self) -> GroupId {
        self.group.expect("scenario must set the group")
    }
}

fn group_id(alias: char) -> GroupId {
    GroupId(u128::from(u32::from(alias)))
}

fn device_id(alias: char) -> DeviceId {
    DeviceId(u128::from(u32::from(alias)))
}

fn leaf(alias: char) -> Leaf {
    Leaf {
        device: device_id(alias),
        kind: LeafKind::Member,
    }
}

#[given(regex = r"^使用 (記憶體|SQLite) sequencer$")]
fn select_backend(world: &mut ScenarioWorld, backend: String) {
    let limits = MembershipLimits {
        leaves: 2,
        executors: 1,
    };
    let registered = [leaf('A'), leaf('B'), leaf('C')];
    let sequencer: Box<dyn Sequencer> = if backend == "SQLite" {
        let connection = Connection::open_in_memory().unwrap();
        connection.execute_batch(SCHEMA).unwrap();
        connection.execute_batch(REGISTRY_SCHEMA).unwrap();
        connection.execute_batch(DEPARTING_SCHEMA).unwrap();
        for leaf in registered {
            provision_registered_leaf(&connection, leaf).unwrap();
        }
        Box::new(SqliteSequencer::new(connection, limits).unwrap())
    } else {
        Box::new(InMemorySequencer::new(limits, registered))
    };
    world.sequencer = Some(sequencer);
}

#[given(regex = r#"^群組 "([A-Z])" 目前在 epoch 0$"#)]
fn create_group(world: &mut ScenarioWorld, alias: char) {
    let group = group_id(alias);
    world
        .backend()
        .create_group(group, device_id('A'), &[device_id('A'), device_id('B')])
        .unwrap();
    world.group = Some(group);
}

#[given("兩個 SQLite 連線共用同一個 epoch 0 群組")]
fn shared_group(world: &mut ScenarioWorld) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("metadata.sqlite");
    let first = Connection::open(&path).unwrap();
    first.pragma_update(None, "journal_mode", "WAL").unwrap();
    first.execute_batch(SCHEMA).unwrap();
    first.execute_batch(REGISTRY_SCHEMA).unwrap();
    first.execute_batch(DEPARTING_SCHEMA).unwrap();
    for device in ['A', 'B'] {
        provision_registered_leaf(&first, leaf(device)).unwrap();
    }
    let second = Connection::open(&path).unwrap();
    let mut first = SqliteSequencer::new(first, MembershipLimits::default()).unwrap();
    let second = SqliteSequencer::new(second, MembershipLimits::default()).unwrap();
    let group = group_id('G');
    first
        .create_group(group, device_id('A'), &[device_id('A'), device_id('B')])
        .unwrap();
    world.group = Some(group);
    world.metadata_dir = Some(dir);
    world.concurrent_connections = Some([first, second]);
}

#[when("兩個連線各送出一筆在 epoch 0 建立的 commit")]
fn concurrent_commits(world: &mut ScenarioWorld) {
    let group = world.group();
    let [first, second] = world.concurrent_connections.take().unwrap();
    let ready = Barrier::new(2);
    let commits = thread::scope(|scope| {
        let [first, second] = [('A', first), ('B', second)].map(|(device, mut sequencer)| {
            let ready = &ready;
            scope.spawn(move || {
                ready.wait();
                let result = sequencer.accept_commit(
                    group,
                    Epoch(0),
                    device_id(device),
                    MembershipChange::default(),
                );
                ((device, Epoch(0)), result)
            })
        });
        [first.join().unwrap(), second.join().unwrap()]
    });
    world.commits.extend(commits);
    world.metadata_dir.take().unwrap().close().unwrap();
}

#[then("只有一筆 commit 成功，另一筆看到目前 epoch 為 1")]
fn one_concurrent_commit_accepted(world: &mut ScenarioWorld) {
    let mut results = world.commits.values();
    let accepted = &Ok(Epoch(1));
    let rejected = &Err(CommitError::Conflict { current: Epoch(1) });
    assert_eq!(results.len(), 2);
    let (first, second) = (results.next().unwrap(), results.next().unwrap());
    assert!((first == accepted && second == rejected) || (first == rejected && second == accepted));
}

#[when(regex = r#"^裝置 "([A-Z])" 送出在 epoch (\d+) 做的 commit$"#)]
fn send_commit(world: &mut ScenarioWorld, device: char, epoch: u64) {
    let group = world.group();
    let result = world.backend().accept_commit(
        group,
        Epoch(epoch),
        device_id(device),
        MembershipChange::default(),
    );
    assert!(world
        .commits
        .insert((device, Epoch(epoch)), result)
        .is_none());
}

#[when(regex = r#"^裝置 "([A-Z])" 對群組 "([A-Z])" 送出 commit$"#)]
fn send_to_unknown_group(world: &mut ScenarioWorld, device: char, alias: char) {
    let result = world.backend().accept_commit(
        group_id(alias),
        Epoch(0),
        device_id(device),
        MembershipChange::default(),
    );
    assert!(world.commits.insert((device, Epoch(0)), result).is_none());
}

#[then(regex = r#"^裝置 "([A-Z])" 的 commit 被接受，群組進入 epoch (\d+)$"#)]
fn accepted(world: &mut ScenarioWorld, device: char, epoch: u64) {
    assert_eq!(
        world.commits.get(&(device, Epoch(epoch - 1))),
        Some(&Ok(Epoch(epoch)))
    );
}

#[then(regex = r#"^裝置 "([A-Z])" 收到衝突回應，內容是目前 epoch 為 (\d+)$"#)]
fn conflict(world: &mut ScenarioWorld, device: char, epoch: u64) {
    assert_eq!(
        world.commits.get(&(device, Epoch(0))),
        Some(&Err(CommitError::Conflict {
            current: Epoch(epoch)
        }))
    );
}

#[then("回應為「群組不存在」")]
fn unknown_group(world: &mut ScenarioWorld) {
    assert_eq!(world.commits.len(), 1);
    assert_eq!(
        world.commits.values().next(),
        Some(&Err(CommitError::UnknownGroup))
    );
}

#[when(regex = r#"^裝置 "([A-Z])" 送出移除 "([A-Z])" 並加入 "([A-Z])" 的 commit$"#)]
fn replace_leaf(world: &mut ScenarioWorld, device: char, removed: char, added: char) {
    let group = world.group();
    let result = world.backend().accept_commit(
        group,
        Epoch(0),
        device_id(device),
        MembershipChange {
            add: &[device_id(added)],
            remove: &[device_id(removed)],
        },
    );
    assert!(world.commits.insert((device, Epoch(0)), result).is_none());
}

#[then(regex = r#"^裝置 "([A-Z])" 無法寄件$"#)]
fn non_member(world: &mut ScenarioWorld, device: char) {
    let group = world.group();
    assert_eq!(
        world.backend().recipients(group, device_id(device)),
        Err(CommitError::NotAMember)
    );
}

#[then(regex = r#"^裝置 "([A-Z])" 的收件名單只有 "([A-Z])"$"#)]
fn recipients(world: &mut ScenarioWorld, device: char, recipient: char) {
    let group = world.group();
    assert_eq!(
        world.backend().recipients(group, device_id(device)),
        Ok(vec![device_id(recipient)])
    );
}

#[when(regex = r#"^裝置 "([A-Z])" 送出增加第三個成員的 commit$"#)]
fn exceed_limit(world: &mut ScenarioWorld, device: char) {
    let group = world.group();
    let result = world.backend().accept_commit(
        group,
        Epoch(0),
        device_id(device),
        MembershipChange {
            add: &[device_id('C')],
            remove: &[],
        },
    );
    assert!(world.commits.insert((device, Epoch(0)), result).is_none());
}

#[then("該 commit 超過群組名單上限")]
fn over_limit(world: &mut ScenarioWorld) {
    assert_eq!(
        world.commits.get(&('A', Epoch(0))),
        Some(&Err(CommitError::LeafLimitExceeded))
    );
}

#[then(regex = r#"^裝置 "([A-Z])" 的 commit 因為新裝置尚未註冊而被拒$"#)]
fn unregistered(world: &mut ScenarioWorld, device: char) {
    assert_eq!(
        world.commits.get(&(device, Epoch(0))),
        Some(&Err(CommitError::UnregisteredLeaf))
    );
}

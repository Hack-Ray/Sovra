use std::collections::BTreeMap;

use cucumber::{given, then, when};
use rusqlite::Connection;
use sovra_protocol::{DeviceId, Epoch, GroupId};
use sovra_sequencer::{
    CommitError, InMemorySequencer, Leaf, LeafKind, MembershipChange, MembershipLimits, Sequencer,
};
use sovra_sequencer_sqlite::SqliteSequencer;

#[derive(cucumber::World, Default)]
pub struct ScenarioWorld {
    sequencer: Option<Box<dyn Sequencer>>,
    group: Option<GroupId>,
    commits: BTreeMap<char, Result<Epoch, CommitError>>,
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
    let sequencer: Box<dyn Sequencer> = if backend == "SQLite" {
        let connection = Connection::open_in_memory().unwrap();
        connection
            .execute_batch(sovra_sequencer_sqlite::SCHEMA)
            .unwrap();
        Box::new(SqliteSequencer::new(connection, limits))
    } else {
        Box::new(InMemorySequencer::new(limits))
    };
    world.sequencer = Some(sequencer);
}

#[given(regex = r#"^群組 "([A-Z])" 目前在 epoch 0$"#)]
fn create_group(world: &mut ScenarioWorld, alias: char) {
    let group = group_id(alias);
    world
        .backend()
        .create_group(group, &[leaf('A'), leaf('B')])
        .unwrap();
    world.group = Some(group);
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
    world.commits.insert(device, result);
}

#[when(regex = r#"^裝置 "([A-Z])" 對群組 "([A-Z])" 送出 commit$"#)]
fn send_to_unknown_group(world: &mut ScenarioWorld, device: char, alias: char) {
    let result = world.backend().accept_commit(
        group_id(alias),
        Epoch(0),
        device_id(device),
        MembershipChange::default(),
    );
    assert!(world.commits.insert(device, result).is_none());
}

#[then(regex = r#"^裝置 "([A-Z])" 的 commit 被接受，群組進入 epoch (\d+)$"#)]
fn accepted(world: &mut ScenarioWorld, device: char, epoch: u64) {
    assert_eq!(world.commits.get(&device), Some(&Ok(Epoch(epoch))));
}

#[then(regex = r#"^裝置 "([A-Z])" 收到衝突回應，內容是目前 epoch 為 (\d+)$"#)]
fn conflict(world: &mut ScenarioWorld, device: char, epoch: u64) {
    assert_eq!(
        world.commits.get(&device),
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
            add: &[leaf(added)],
            remove: &[device_id(removed)],
        },
    );
    assert!(world.commits.insert(device, result).is_none());
}

#[then(regex = r#"^裝置 "([A-Z])" 無法寄件$"#)]
fn non_member(world: &mut ScenarioWorld, device: char) {
    let group = world.group();
    assert_eq!(
        world.backend().recipients(group, device_id(device)),
        Err(CommitError::NotAMember)
    );
}

#[then(regex = r#"^裝置 "([A-Z])" 的收件名單為 "([A-Z])" 與 "([A-Z])"$"#)]
fn recipients(world: &mut ScenarioWorld, device: char, first: char, second: char) {
    let group = world.group();
    assert_eq!(
        world.backend().recipients(group, device_id(device)),
        Ok(vec![device_id(first), device_id(second)])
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
            add: &[leaf('C')],
            remove: &[],
        },
    );
    assert!(world.commits.insert(device, result).is_none());
}

#[then("該 commit 超過群組名單上限")]
fn over_limit(world: &mut ScenarioWorld) {
    assert_eq!(
        world.commits.get(&'A'),
        Some(&Err(CommitError::LeafLimitExceeded))
    );
}

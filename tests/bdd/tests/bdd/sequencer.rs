use std::collections::BTreeMap;

use cucumber::{given, then, when};
use sovra_protocol::{Epoch, GroupId};
use sovra_sequencer::{CommitError, InMemorySequencer, Sequencer};

#[derive(cucumber::World, Debug, Default)]
pub struct ScenarioWorld {
    pub(crate) directory: crate::device_directory::Fixture,
    sequencer: InMemorySequencer,
    group: Option<GroupId>,
    commits: BTreeMap<String, Result<Epoch, CommitError>>,
}

fn group_id(alias: char) -> GroupId {
    GroupId(u128::from(u32::from(alias)))
}

#[given(regex = r#"^群組 "([A-Z])" 目前在 epoch 0$"#)]
fn create_group(world: &mut ScenarioWorld, alias: char) {
    let group = group_id(alias);
    world.sequencer.create_group(group);
    world.group = Some(group);
}

#[when(regex = r#"^裝置 "([A-Z])" 送出在 epoch (\d+) 做的 commit$"#)]
fn send_commit(world: &mut ScenarioWorld, device: String, epoch: u64) {
    let group = world.group.expect("scenario must set the group");
    let result = world.sequencer.accept_commit(group, Epoch(epoch));
    assert!(world.commits.insert(device, result).is_none());
}

#[when(regex = r#"^裝置 "([A-Z])" 對群組 "([A-Z])" 送出 commit$"#)]
fn send_to_unknown_group(world: &mut ScenarioWorld, device: String, alias: char) {
    let result = world.sequencer.accept_commit(group_id(alias), Epoch(0));
    assert!(world.commits.insert(device, result).is_none());
}

#[then(regex = r#"^裝置 "([A-Z])" 的 commit 被接受，群組進入 epoch (\d+)$"#)]
fn accepted(world: &mut ScenarioWorld, device: String, epoch: u64) {
    assert_eq!(world.commits.get(&device), Some(&Ok(Epoch(epoch))));
}

#[then(regex = r#"^裝置 "([A-Z])" 收到衝突回應，內容是目前 epoch 為 (\d+)$"#)]
fn conflict(world: &mut ScenarioWorld, device: String, epoch: u64) {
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

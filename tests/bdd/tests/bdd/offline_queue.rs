use cucumber::given;

use crate::sequencer::ScenarioWorld;

#[given(regex = r#"^群組 "[A-Z]" 的成員裝置有 "[A-Z]"、"[A-Z]"、"[A-Z]"$"#)]
fn seed_queue_members(_world: &mut ScenarioWorld) {
    panic!("offline queue fixture pending: wire the in-memory queue before removing @pending");
}

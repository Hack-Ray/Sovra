mod device_deactivation;
mod device_directory;
mod gateway;
mod passkey_auth;
mod queue_sqlite;
mod sequencer;
mod web_push;

use std::{ffi::OsStr, path::Path};

use cucumber::{cli, writer::Stats as _, World as _};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let features = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../features");
    for file in [
        "sequencer.feature",
        "offline_queue.feature",
        "device_directory.feature",
        "passkey_auth.feature",
        "queue_sqlite.feature",
        "gateway.feature",
        "device_deactivation.feature",
        "web_push.feature",
    ] {
        assert!(features.join(file).is_file(), "missing BDD feature: {file}");
    }

    let result = sequencer::ScenarioWorld::cucumber()
        .fail_on_skipped()
        .with_cli(cli::Opts::<_, _, _, cli::Empty>::default())
        .filter_run(&features, |feature, rule, scenario| {
            let file = feature.path.as_deref().and_then(Path::file_name);
            match file.and_then(OsStr::to_str) {
                Some(
                    file @ ("sequencer.feature"
                    | "offline_queue.feature"
                    | "device_directory.feature"),
                ) => {
                    let mut tags = feature
                        .tags
                        .iter()
                        .chain(rule.into_iter().flat_map(|rule| &rule.tags))
                        .chain(&scenario.tags);
                    if tags.any(|tag| tag == "pending") {
                        println!(
                            "PENDING {file}:{} {}",
                            scenario.position.line, scenario.name
                        );
                        false
                    } else {
                        // Non-pending offline_queue scenarios run in the SQLite queue world below.
                        file != "offline_queue.feature"
                    }
                }
                _ => false,
            }
        })
        .await;

    assert!(!result.execution_has_failed(), "BDD execution failed");
    assert!(result.passed_steps() > 0, "BDD executed no steps");

    let result = queue_sqlite::QueueWorld::cucumber()
        .fail_on_skipped()
        .with_cli(cli::Opts::<_, _, _, cli::Empty>::default())
        .filter_run(&features, |feature, _, scenario| {
            let file = feature
                .path
                .as_deref()
                .and_then(Path::file_name)
                .and_then(OsStr::to_str);
            matches!(file, Some("offline_queue.feature" | "queue_sqlite.feature"))
                && !scenario.tags.iter().any(|tag| tag == "pending")
        })
        .await;
    assert!(!result.execution_has_failed(), "SQLite queue BDD failed");
    assert!(
        result.passed_steps() > 0,
        "SQLite queue BDD executed no steps"
    );

    let result = web_push::PushWorld::cucumber()
        .fail_on_skipped()
        .with_cli(cli::Opts::<_, _, _, cli::Empty>::default())
        .run(features.join("web_push.feature"))
        .await;
    assert!(!result.execution_has_failed(), "Push BDD failed");
    assert!(result.passed_steps() > 0, "Push BDD executed no steps");

    let result = gateway::GatewayWorld::cucumber()
        .fail_on_skipped()
        .with_cli(cli::Opts::<_, _, _, cli::Empty>::default())
        .run(features.join("gateway.feature"))
        .await;
    assert!(!result.execution_has_failed(), "Gateway BDD failed");
    assert!(result.passed_steps() > 0, "Gateway BDD executed no steps");

    let result = device_deactivation::DeactivationWorld::cucumber()
        .fail_on_skipped()
        .with_cli(cli::Opts::<_, _, _, cli::Empty>::default())
        .run(features.join("device_deactivation.feature"))
        .await;
    assert!(
        !result.execution_has_failed(),
        "Device deactivation BDD failed"
    );
    assert!(
        result.passed_steps() > 0,
        "Device deactivation BDD executed no steps"
    );

    let result = passkey_auth::PasskeyWorld::cucumber()
        .fail_on_skipped()
        .with_cli(cli::Opts::<_, _, _, cli::Empty>::default())
        .run(features.join("passkey_auth.feature"))
        .await;
    assert!(!result.execution_has_failed(), "Passkey BDD failed");
    assert!(result.passed_steps() > 0, "Passkey BDD executed no steps");
}

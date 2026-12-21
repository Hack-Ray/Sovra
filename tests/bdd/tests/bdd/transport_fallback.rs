use cucumber::{given, then, when, World};
use serde_json::{json, Value};
use std::{path::Path, process::Command};

#[derive(Debug, Default, World)]
pub struct TransportWorld {
    network: &'static str,
    result: Value,
}

#[given("網路允許 UDP 443")]
fn udp(world: &mut TransportWorld) {
    world.network = "udp";
}

#[given("UDP 被阻擋而 WebTransport 交握沒有回應")]
fn blocked(world: &mut TransportWorld) {
    world.network = "blocked";
}

#[given("用戶端已透過 WebTransport 收到並確認第一則訊息")]
fn switching(world: &mut TransportWorld) {
    world.network = "switch";
}

#[when("用戶端連線至 gateway")]
#[when("用戶端切換網路導致連線中斷，期間有第二則訊息送達")]
fn connect(world: &mut TransportWorld) {
    let script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../web/tests/transport/fallback.mjs");
    let output = Command::new("node")
        .arg(script)
        .arg(world.network)
        .output()
        .expect("Node.js required for browser transport BDD");
    assert!(output.status.success(), "browser transport scenario failed");
    world.result = serde_json::from_slice(&output.stdout).expect("transport measurements");
}

#[then("用戶端以 WebTransport 雙向收送訊框")]
fn direct(world: &mut TransportWorld) {
    assert_eq!(world.result["kind"], "webtransport");
    assert_eq!(world.result["reasons"], json!([]));
}

#[then("用戶端在 3 秒內改用 WebSocket 並能雙向收送訊框")]
fn fallback(world: &mut TransportWorld) {
    assert_eq!(world.result["kind"], "websocket");
    assert!(world.result["elapsed"].as_f64().unwrap() <= 3000.);
}

#[then("退回紀錄只有逾時原因")]
fn reason(world: &mut TransportWorld) {
    assert_eq!(world.result["reasons"], json!(["timeout"]));
}

#[then("用戶端重連後從已確認的游標續傳並收到第二則訊息")]
fn reconnect(world: &mut TransportWorld) {
    assert_eq!(world.result, json!({"attempts":2,"cursor":2,"reasons":[]}));
}

#[given("瀏覽器的串流沒有非同步迭代器且 WebTransport 無法連線")]
fn backlog(world: &mut TransportWorld) {
    world.network = "backlog";
}

#[then("用戶端以一條 WebSocket 連線接收 256 則積壓訊息與回應")]
fn backlog_delivered(world: &mut TransportWorld) {
    assert_eq!(
        world.result,
        json!({"attempts":1,"received":256,"reasons":["handshake_failed"]})
    );
}

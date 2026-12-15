import { spawnSync } from "node:child_process";
import { mkdirSync } from "node:fs";
import { fileURLToPath } from "node:url";

const crate = fileURLToPath(new URL("../../crates/sovra-client-wasm/", import.meta.url));
const output = fileURLToPath(new URL("../public/crypto-wasm/", import.meta.url));
const target = "wasm32-unknown-unknown";

function run(command, args) {
  const result = spawnSync(command, args, { cwd: crate, stdio: "inherit" });
  if (result.error) throw result.error;
  if (result.status !== 0) process.exit(result.status ?? 1);
}

run("cargo", ["build", "--locked", "--release", "--target", target, "--target-dir", "target"]);
mkdirSync(output, { recursive: true });
run("wasm-bindgen", ["--target", "web", "--no-typescript", "--out-dir", output,
  `target/${target}/release/sovra_client_wasm.wasm`]);

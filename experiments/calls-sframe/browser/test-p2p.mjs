import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";

import { chromium } from "playwright";

const routes = new Map([
  ["/", ["index.html", "text/html"]],
  ["/keys.mjs", ["keys.mjs", "text/javascript"]],
  ["/meeting.mjs", ["meeting.mjs", "text/javascript"]],
  ["/relay.mjs", ["relay.mjs", "text/javascript"]],
  ["/p2p.mjs", ["p2p.mjs", "text/javascript"]],
  ["/worker.mjs", ["worker.mjs", "text/javascript"]],
  ["/pkg/sovra_calls_sframe_experiment.js", ["pkg/sovra_calls_sframe_experiment.js", "text/javascript"]],
  ["/pkg/sovra_calls_sframe_experiment_bg.wasm", ["pkg/sovra_calls_sframe_experiment_bg.wasm", "application/wasm"]],
]);
const server = createServer(async (request, response) => {
  const route = routes.get(request.url);
  if (!route) {
    response.writeHead(404).end();
    return;
  }
  const [file, contentType] = route;
  try {
    const content = await readFile(new URL(file, import.meta.url));
    response.writeHead(200, { "Content-Type": contentType }).end(content);
  } catch {
    response.writeHead(404).end();
  }
});

await new Promise((resolve, reject) => server.once("error", reject).listen(0, "127.0.0.1", resolve));
try {
  const browser = await chromium.launch({
    executablePath: process.env.SOVRA_TEST_CHROMIUM || undefined,
    args: ["--disable-dev-shm-usage", "--allow-loopback-in-peer-connection", "--use-fake-device-for-media-stream"],
  });
  try {
    const page = await browser.newPage({ permissions: ["microphone", "camera"] });
    await page.goto(`http://127.0.0.1:${server.address().port}`);
    {
      const roundTrip = await page.evaluate(async () => {
        const { default: init, SFrameSender, SFrameReceiver } = await import(
          "/pkg/sovra_calls_sframe_experiment.js"
        );
        await init();
        const { trackKey, fixtureExporter } = await import("/keys.mjs");
        const exporter = await fixtureExporter();
        const { key: ownKey } = await trackKey(exporter, 0, 0);
        const { key: differentKey } = await trackKey(exporter, 0, 0);
        const rebuilt = new SFrameSender(1, differentKey);
        const sender = new SFrameSender(1, ownKey);
        const receiver = new SFrameReceiver(1, ownKey);
        const unrelated = new SFrameReceiver(1, differentKey);
        ownKey.fill(0);
        differentKey.fill(0);
        try {
          const input = Uint8Array.of(7, 19, 32, 36);
          const encrypted = sender.encrypt(input);
          const next = sender.encrypt(input);
          const restarted = rebuilt.encrypt(input);
          let wrongKeyRejected = false;
          try {
            unrelated.decrypt(encrypted);
          } catch {
            wrongKeyRejected = true;
          }
          return {
            isolatedRestart: encrypted.some((value, i) => value !== restarted[i]),
            grows: encrypted.length > input.length,
            advances: encrypted.some((value, index) => value !== next[index]),
            restoresInput: String(receiver.decrypt(encrypted)) === String(input),
            wrongKeyRejected,
          };
        } finally {
          rebuilt.free();
          sender.free();
          receiver.free();
          unrelated.free();
        }
      });
      assert.deepEqual(roundTrip, {
        isolatedRestart: true, grows: true, advances: true, restoresInput: true, wrongKeyRejected: true,
      });
      process.stdout.write(JSON.stringify({ browser: browser.version(), ...roundTrip }) + "\n");
    }
    if (!process.argv.includes("--protocol-only")) {
      await assert.rejects(page.evaluate(async () => {
        const { runMeeting } = await import("/meeting.mjs");
        await runMeeting(21);
      }), /Invalid meeting size/);

      for (const room of [2, 5, 20]) {
        await page.locator("#participants").fill(String(room));
        await page.locator("#start").click();
        const result = page.locator("#result[data-status]");
        await result.waitFor({ timeout: 90_000 });
        const output = await result.innerText();
        assert.equal(await result.getAttribute("data-status"), "pass", output);
        const stats = JSON.parse(output);
        if (room === 2) {
          assert.deepEqual(stats.candidateTypes, ["host", "host"]);
          assert.ok(stats.videoFrames > 0 && stats.audioSamples > 0);
          assert.equal(stats.transforms.length, 4);
          assert.ok(stats.transforms.every(({ frames, overheadBytes }) => frames === 5 && overheadBytes > 0));
        } else {
          assert.equal(stats.before.count, room);
          assert.equal(stats.after.count, room - 1);
          assert.ok(stats.after.oldKeyRejected);
          for (const epoch of [stats.before, stats.after]) {
            assert.equal(epoch.highWidth, 320);
            assert.equal(epoch.lowWidth, 80);
            assert.ok(epoch.postSwitchAudio >= 20);
            assert.ok(epoch.uploadKbps.every((rate) => rate > 0));
          }
        }
        process.stdout.write(JSON.stringify({ room, ...stats }) + "\n");
      }
    }
  } finally {
    await browser.close();
  }
} finally {
  await new Promise((resolve) => server.close(resolve));
}

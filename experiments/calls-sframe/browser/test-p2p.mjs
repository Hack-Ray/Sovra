import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";

import { chromium } from "playwright";

const routes = new Map([
  ["/", ["index.html", "text/html"]],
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
    args: ["--disable-dev-shm-usage", "--allow-loopback-in-peer-connection"],
  });
  try {
    const page = await browser.newPage();
    await page.goto(`http://127.0.0.1:${server.address().port}`);
    if (process.argv.includes("--protocol-only")) {
      const roundTrip = await page.evaluate(async () => {
        const { default: init, SFrameSender, SFrameReceiver } = await import(
          "/pkg/sovra_calls_sframe_experiment.js"
        );
        await init();
        const ownKey = crypto.getRandomValues(new Uint8Array(32));
        const differentKey = crypto.getRandomValues(new Uint8Array(32));
        const sender = new SFrameSender(1, ownKey);
        const receiver = new SFrameReceiver(1, ownKey);
        const unrelated = new SFrameReceiver(1, differentKey);
        ownKey.fill(0);
        differentKey.fill(0);
        try {
          const input = Uint8Array.of(7, 19, 32, 36);
          const encrypted = sender.encrypt(input);
          const next = sender.encrypt(input);
          let wrongKeyRejected = false;
          try {
            unrelated.decrypt(encrypted);
          } catch {
            wrongKeyRejected = true;
          }
          return {
            grows: encrypted.length > input.length,
            advances: encrypted.some((value, index) => value !== next[index]),
            restoresInput: String(receiver.decrypt(encrypted)) === String(input),
            wrongKeyRejected,
          };
        } finally {
          sender.free();
          receiver.free();
          unrelated.free();
        }
      });
      assert.deepEqual(roundTrip, {
        grows: true, advances: true, restoresInput: true, wrongKeyRejected: true,
      });
      process.stdout.write(JSON.stringify({ browser: browser.version(), ...roundTrip }) + "\n");
    } else {
      await page.locator("#start").click();
      await page.locator("#result[data-status]").waitFor({ timeout: 30_000 });
      const result = page.locator("#result");
      const output = await result.innerText();
      assert.equal(await result.getAttribute("data-status"), "pass", output);
      const stats = JSON.parse(output);
      assert.deepEqual(stats.candidateTypes, ["host", "host"]);
      assert.ok(stats.videoFrames > 0 && stats.audioSamples > 0);
      assert.equal(stats.transforms.length, 4);
      assert.ok(stats.transforms.every(({ frames, overheadBytes }) => frames === 5 && overheadBytes > 0));
      process.stdout.write(JSON.stringify({ browser: browser.version(), ...stats }, null, 2) + "\n");
    }
  } finally {
    await browser.close();
  }
} finally {
  await new Promise((resolve) => server.close(resolve));
}

"""Browser acceptance scenarios from features/openmls_wasm.feature."""

from functools import partial
from pathlib import Path
from statistics import median
from threading import Thread
import gzip
import json
import os
import unittest

from playwright.sync_api import Error, sync_playwright

from relay import INBOXES, LOCK, Relay, ThreadingHTTPServer

ROOT = Path(__file__).resolve().parent


def call(page, operation, value=None):
    return page.evaluate(
        "([operation, value]) => sovraPrototype.call(operation, value)",
        [operation, value],
    )


def load_page(context, url, device):
    page = context.new_page()
    page.goto(f"{url}/?device={device}")
    page.wait_for_function("typeof sovraPrototype !== 'undefined'")
    return page


def packets(device):
    with LOCK:
        return list(INBOXES[device])


class BrowserScenarios(unittest.TestCase):
    def test_exchange_update_and_concurrent_tabs(self):
        handler = partial(Relay, directory=ROOT / "web")
        with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
            thread = Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                self.exercise_browsers(f"http://127.0.0.1:{server.server_port}")
            finally:
                server.shutdown()
                thread.join()

    def exercise_browsers(self, url):
        chromium = os.environ.get("CHROMIUM_EXECUTABLE")
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(executable_path=chromium, headless=True)
            try:
                alice_context = browser.new_context()
                bob_context = browser.new_context()
                alice = load_page(alice_context, url, "alice")
                bob = load_page(bob_context, url, "bob")
                report = self.exchange_and_update(alice, bob)

                second_tab = load_page(alice_context, url, "alice")
                # CDP dispatches both calls without waiting for either result.
                # A shared clock deadline removes reliance on Python call timing.
                deadline = alice.evaluate("Date.now() + 500")
                for tab, payload in [(alice, "並行訊息甲"), (second_tab, "並行訊息乙")]:
                    tab.evaluate(
                        """([deadline, payload]) => {
                            globalThis.concurrentResult = new Promise((resolve) =>
                                setTimeout(resolve, Math.max(0, deadline - Date.now())))
                              .then(() => sovraPrototype.call("send", payload));
                            return true;
                        }""",
                        [deadline, payload],
                    )
                alice.evaluate("concurrentResult")
                second_tab.evaluate("concurrentResult")
                queued = packets("bob")
                self.assertEqual(len(queued), 2)
                self.assertNotEqual(queued[0][1], queued[1][1])
                self.assertEqual(
                    {call(bob, "receive")["text"], call(bob, "receive")["text"]},
                    {"並行訊息甲", "並行訊息乙"},
                )

                # Deliver the second packet again. A replay cannot decrypt twice.
                with LOCK:
                    INBOXES["bob"].append(queued[1])
                with self.assertRaisesRegex(Error, "could not decrypt message"):
                    call(bob, "receive")
                report["browser_version"] = browser.version
            finally:
                browser.close()
        wasm = (ROOT / "web/pkg/mls_bg.wasm").read_bytes()
        report["wasm_bytes"] = len(wasm)
        report["wasm_gzip_bytes"] = len(gzip.compress(wasm, mtime=0))
        print(json.dumps(report, ensure_ascii=False, sort_keys=True), flush=True)

    def exchange_and_update(self, alice, bob):
        alice_init = call(alice, "status")["initMs"]
        bob_init = call(bob, "status")["initMs"]
        call(bob, "publishKeyPackage")
        self.assertEqual([kind for kind, _ in packets("alice")], ["key-package"])
        initial_epoch = call(alice, "createGroup")
        self.assertEqual(call(bob, "join"), initial_epoch)

        encrypt = []
        decrypt = []
        for sender, recipient, recipient_id in [(alice, bob, "bob"), (bob, alice, "alice")]:
            for turn in range(20):
                message = f"瀏覽器端明文，本機中繼不應看見，測試回合 {turn}"
                result = call(sender, "send", message)
                [(kind, packet)] = packets(recipient_id)
                self.assertEqual(kind, "message")
                self.assertIsInstance(packet, bytes)
                self.assertNotIn(message.encode(), packet)
                self.assertEqual(result["packetBytes"], len(packet))
                decoded = call(recipient, "receive")
                self.assertEqual(decoded["text"], message)
                encrypt.append(result["encryptMs"])
                decrypt.append(decoded["decryptMs"])

        epoch = call(alice, "createCommit")
        self.assertEqual(epoch, initial_epoch + 1)
        self.assertEqual(call(bob, "applyCommit"), epoch)
        call(bob, "send", "更新後仍可讀取")
        self.assertEqual(call(alice, "receive")["text"], "更新後仍可讀取")
        return {
            "initialization_ms": {"alice": round(alice_init, 3), "bob": round(bob_init, 3)},
            "encryption_median_ms": round(median(encrypt), 3),
            "decryption_median_ms": round(median(decrypt), 3),
            "round_trip_samples": len(encrypt),
        }


if __name__ == "__main__":
    unittest.main()

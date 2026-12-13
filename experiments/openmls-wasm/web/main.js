const device = new URLSearchParams(location.search).get("device") ?? "alice";
const output = document.querySelector("#result");
document.querySelector("#device").textContent = device;

if (navigator.storage?.persist) {
  void navigator.storage.persist().catch(() => false);
}

if (!("SharedWorker" in globalThis)) {
  output.textContent = "此瀏覽器無法執行 SharedWorker。";
  throw new Error("SharedWorker required");
}

const worker = new SharedWorker("./worker.js", { type: "module" });
const inflight = new Map();
let sequence = 0;

worker.port.onmessage = ({ data }) => {
  const request = inflight.get(data.id);
  if (!request) return;
  inflight.delete(data.id);
  clearTimeout(request.timeout);
  if (data.error) request.reject(new Error(data.error));
  else request.resolve(data.result);
};

function call(operation, value) {
  return new Promise((resolve, reject) => {
    const id = ++sequence;
    const timeout = setTimeout(() => {
      inflight.delete(id);
      reject(new Error("SharedWorker response timed out"));
    }, 5000);
    inflight.set(id, { resolve, reject, timeout });
    worker.port.postMessage({ id, device, operation, value });
  });
}

// Small automation surface used by the browser acceptance test.
globalThis.sovraPrototype = { call };

for (const button of document.querySelectorAll("[data-op]")) {
  button.addEventListener("click", async () => {
    try {
      const value = document.querySelector("#message").value;
      const result = await call(button.dataset.op, value);
      output.textContent = result == null ? "完成" : JSON.stringify(result);
    } catch (error) {
      output.textContent = error.message;
    }
  });
}

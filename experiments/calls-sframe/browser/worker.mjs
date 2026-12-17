import init, { SFrameReceiver, SFrameSender } from "./pkg/sovra_calls_sframe_experiment.js";

const ready = init();

self.onrtctransform = async ({ transformer }) => {
  try {
    await ready;
    const { direction, kind, keyId, key } = transformer.options;
    const outgoing = direction === "send";
    const codec = outgoing ? new SFrameSender(keyId, key) : new SFrameReceiver(keyId, key);
    key.fill(0);
    let frames = 0;
    let overheadBytes = 0;
    let transformMs = 0;
    const transform = new TransformStream({
      transform(frame, controller) {
        const input = new Uint8Array(frame.data);
        // Empty RTP padding carries no SFrame. Never release it to the decoder.
        if (!input.byteLength) return;
        const start = performance.now();
        const output = outgoing ? codec.encrypt(input) : codec.decrypt(input);
        transformMs += performance.now() - start;
        if (outgoing && output.byteLength <= input.byteLength) {
          throw new Error("Unexpected SFrame size");
        }
        overheadBytes += Math.abs(output.byteLength - input.byteLength);
        frame.data = output.buffer;
        controller.enqueue(frame);
        frames += 1;
        if (frames === 5 || frames === 20) {
          self.postMessage({ direction, kind, frames, overheadBytes, transformMs });
        }
      },
    });
    try {
      await transformer.readable.pipeThrough(transform).pipeTo(transformer.writable);
    } finally {
      codec.free();
    }
  } catch {
    self.postMessage({ error: "SFrame transform failed" });
  }
};

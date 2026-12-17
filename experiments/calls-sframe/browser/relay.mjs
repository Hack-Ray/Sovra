// This worker receives only track IDs, route masks and SFrame payloads.
// Consume the RTP frames before the decoder. Dispatch one copy for fan-out.
let routes = [];
const video = new Map();
self.onmessage = ({ data }) => {
  routes = data;
  for (const receiver of video.values()) {
    receiver.sendKeyFrameRequest().catch(() => self.postMessage({ error: true }));
  }
};

self.onrtctransform = async ({ transformer }) => {
  const { source, layer } = transformer.options;
  if (layer) video.set(source * 4 + layer, transformer);
  let sequence = 0;
  try {
    await transformer.readable.pipeTo(new WritableStream({
      write(frame) {
        if (!frame.data.byteLength) return;
        const targets = [];
        for (let id = 0; id < routes.length; id++) {
          if (routes[id][source] & (1 << layer)) targets.push(id);
        }
        const packet = new Uint8Array(6 + frame.data.byteLength);
        packet.set([source, layer]);
        new DataView(packet.buffer).setUint32(2, sequence++);
        packet.set(new Uint8Array(frame.data), 6);
        self.postMessage({ targets, packet }, [packet.buffer]);
      },
    }));
  } catch {
    self.postMessage({ error: true });
  }
};

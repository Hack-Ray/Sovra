import init, { local_routes, SFrameReceiver } from "./pkg/sovra_calls_sframe_experiment.js";
import { createVideoFixture, negotiate, preferCodec, waitUntil } from "./p2p.mjs";
import { deriveKey, fixtureExporter, trackKey } from "./keys.mjs";

const encodings = [
  { maxBitrate: 32_000 },
  { maxBitrate: 160_000, scaleResolutionDownBy: 4 },
  { maxBitrate: 460_000, scaleResolutionDownBy: 2 },
  { maxBitrate: 960_000, scaleResolutionDownBy: 1 },
];

function subscriptions(count, budget) {
  // Endpoint 0 is speaking. Each subscriber has one visible neighbour.
  return Array.from({ length: count }, (_, id) =>
    local_routes(count, id, 0, 1 << ((id + 1) % count), id === 1 ? budget : 3000));
}

async function decodeWidth(data) {
  let width = 0;
  const decoder = new VideoDecoder({
    output(frame) {
      width = frame.displayWidth;
      frame.close();
    },
    error() {},
  });
  decoder.configure({ codec: "vp8" });
  try {
    decoder.decode(new EncodedVideoChunk({ type: "key", timestamp: 0, data }));
    await decoder.flush();
  } catch (error) {
    if (!["EncodingError", "DataError"].includes(error.name)) throw error;
  } finally {
    if (decoder.state !== "closed") decoder.close();
  }
  return width;
}

// Whole-epoch restart fences queued packets and resets every sender before a
// reduced roster can publish. Only the test observer retains the old exporter.
export async function runMeeting(count) {
  if (!Number.isInteger(count) || count < 3 || count > 20) throw new Error("Invalid meeting size");
  await init();
  const exporter = await fixtureExporter();
  const before = await runEpoch(count, exporter);
  if (count === 3) return { before };
  const after = await runEpoch(count - 1, await fixtureExporter(), exporter);
  return { before, after };
}

async function runEpoch(count, exporter, departed) {
  const relay = new Worker(new URL("./relay.mjs", import.meta.url), { type: "module" });
  const sender = new Worker(new URL("./worker.mjs", import.meta.url), { type: "module" });
  const audio = new AudioContext();
  const oscillator = audio.createOscillator();
  const destination = audio.createMediaStreamDestination();
  oscillator.connect(destination);
  const { stream, timer } = createVideoFixture();
  const peers = [], channels = [], keys = [], tracks = [];
  const uploaded = Array(count).fill(0);
  const received = Array.from({ length: count }, () => new Uint8Array(count));
  const codecs = new Map();
  const rejected = new Set();
  let failed, started, bytesOut = 0, audioFrames = 0, previousAudio;
  const active = new Set();
  const encodingTimes = [];
  let lowOnly = false;
  const decoded = {};
  const audioDecoder = new AudioDecoder({
    output(frame) { audioFrames++; frame.close(); },
    error() { failed = "Opus decode failed"; },
  });
  audioDecoder.configure({ codec: "opus", sampleRate: 48000, numberOfChannels: 2 });

  const fail = () => { failed = "Media worker failed"; };
  sender.onerror = relay.onerror = fail;
  sender.onmessage = ({ data }) => {
    if (data.error) fail();
    if (data.frames === 20) encodingTimes.push(data.transformMs / data.frames);
  };
  relay.onmessage = ({ data }) => {
    if (data.error) return fail();
    const { targets, packet } = data;
    const [source, layer] = packet;
    active.add(source * 4 + layer);
    if (!started) return;
    uploaded[source] += packet.byteLength - 6;
    for (const id of targets) {
      try { channels[id].send(packet); } catch { return fail(); }
      bytesOut += packet.byteLength;
    }
  };

  // Test observer at the receiving endpoint. The negative decode uses exactly
  // the forwarded payload and the same VP8 decoder as the positive control.
  async function inspect(layer, packet, plain) {
    if (departed && !rejected.has(layer)) {
      const { context, keyId } = keys[layer];
      const stale = await deriveKey(departed, context);
      const previous = new SFrameReceiver(keyId, stale);
      stale.fill(0);
      try {
        previous.decrypt(packet);
        failed = "Departed member opened a new frame";
      } catch {
        rejected.add(layer);
      } finally {
        previous.free();
      }
    }
    if (!layer || decoded[layer] !== undefined || (plain[0] & 1)) return;
    decoded[layer] = 0;
    if (await decodeWidth(packet)) throw new Error("Relay could decode a frame");
    const width = await decodeWidth(plain);
    if (!width) throw new Error("Authenticated VP8 key frame failed");
    decoded[layer] = width;
  }

  function receive(id, buffer) {
    const bytes = new Uint8Array(buffer);
    const [source, layer] = bytes;
    const sequence = new DataView(buffer).getUint32(2);
    const index = source * 4 + layer;
    const { keyId, key } = keys[index];
    const slot = id * count * encodings.length + index;
    if (!codecs.has(slot)) codecs.set(slot, new SFrameReceiver(keyId, key));
    const packet = bytes.subarray(6);
    const plain = codecs.get(slot).decrypt(packet);
    if (id === 1 && layer) {
      if (layer === 1 && !lowOnly) {
        // All sources share this ordered channel. No old layer may follow.
        lowOnly = true;
        received[id].fill(0);
      }
      if (lowOnly && layer !== 1) failed = "Unexpected video layer after switch";
    }
    received[id][source] |= 1 << layer;
    if (id !== 1 || source !== 0) return;
    if (layer === 0) {
      if (previousAudio !== undefined && sequence !== previousAudio + 1) failed = "Audio gap";
      previousAudio = sequence;
      audioDecoder.decode(new EncodedAudioChunk({ type: "key", timestamp: sequence * 20000, data: plain }));
    }
    inspect(layer, packet, plain).catch(() => { failed = "Frame inspection failed"; });
  }

  async function connect(source) {
    const publisher = new RTCPeerConnection({ iceServers: [] });
    const sfu = new RTCPeerConnection({ iceServers: [] });
    peers.push(publisher, sfu);
    // Reliable WebRTC return path for exact byte and sequence comparisons.
    const downlink = publisher.createDataChannel("forwarded");
    downlink.binaryType = "arraybuffer";
    downlink.onmessage = ({ data }) => {
      try { receive(source, data); } catch { failed = "Endpoint authentication failed"; }
    };
    sfu.ondatachannel = ({ channel }) => { channels[source] = channel; };
    const uplinks = [];
    sfu.ontrack = ({ transceiver, receiver }) => {
      const layer = uplinks.findIndex((t) => t.mid === transceiver.mid);
      if (layer < 0) return fail();
      receiver.transform = new RTCRtpScriptTransform(relay, { source, layer });
    };
    // Separate m-lines let the loopback SFU see all encodings through the
    // browser receiver API, which otherwise selects a single simulcast RID.
    for (const [layer, encoding] of encodings.entries()) {
      const track = (layer ? stream : destination.stream).getTracks()[0].clone();
      tracks.push(track);
      const uplink = publisher.addTransceiver(track, {
        direction: "sendonly", sendEncodings: [encoding],
      });
      uplinks.push(uplink);
      preferCodec(uplink, track);
      const material = await trackKey(exporter, source, layer);
      keys[source * 4 + layer] = material;
      uplink.sender.transform = new RTCRtpScriptTransform(sender, {
        direction: "send", kind: track.kind, key: material.key, keyId: material.keyId,
      });
    }
    await negotiate(publisher, sfu);
  }

  async function until(check, label) {
    await waitUntil(() => {
      if (failed) throw new Error(failed);
      return check();
    }, label);
  }

  try {
    oscillator.start();
    await audio.resume();
    const members = Array.from({ length: count }, (_, i) => i);
    await Promise.all(members.map(connect));
    await until(() => active.size === count * 4 &&
      members.every((id) => channels[id]?.readyState === "open"), "all four uplinks and return paths");
    const high = subscriptions(count, 3000);
    const low = subscriptions(count, 500);
    const matches = (row, id) => row.every((mask, source) => mask === received[id][source]);
    // Retransmit PLI for a missing key frame. Chromium coalesces nearby
    // requests, e.g. if a publisher just joined or the selected layer changed.
    async function switchTo(routes, layer, ready, label) {
      relay.postMessage(routes);
      const retry = setInterval(() => {
        if (!decoded[layer]) relay.postMessage(routes);
      }, 1500);
      try {
        await until(() => decoded[layer] && ready(), label);
      } finally {
        clearInterval(retry);
      }
    }
    started = performance.now();
    await switchTo(high, 3, () => audioFrames >= 65 && high.every(matches),
      "authenticated high layer and audio");
    const atSwitch = audioFrames;
    await switchTo(low, 1, () => audioFrames >= atSwitch + 20 && matches(low[1], 1) &&
      (!departed || (rejected.has(0) && rejected.has(1))), "low layer and continuous Opus");
    await audioDecoder.flush();
    const ms = performance.now() - started;
    if (failed) throw new Error(failed);
    if (!encodingTimes.length) throw new Error("No timing samples");
    return {
      count, highWidth: decoded[3], lowWidth: decoded[1], audioFrames,
      postSwitchAudio: audioFrames - atSwitch, oldKeyRejected: rejected.has(0) && rejected.has(1),
      ms: Math.round(ms), uploadKbps: uploaded.map((bytes) => Math.round(8 * bytes / ms)),
      ingressKbps: Math.round(8 * uploaded.reduce((a, b) => a + b, 0) / ms),
      egressKbps: Math.round(8 * bytesOut / ms),
      sampledTracks: encodingTimes.length,
      encryptionUs: Math.round(1000 * encodingTimes.reduce((a, b) => a + b, 0) / encodingTimes.length),
    };
  } finally {
    sender.terminate();
    relay.terminate();
    for (const peer of peers) peer.close();
    for (const track of [...tracks, ...stream.getTracks(), ...destination.stream.getTracks()]) track.stop();
    for (const item of keys) item?.key.fill(0);
    for (const codec of codecs.values()) codec.free();
    if (audioDecoder.state !== "closed") audioDecoder.close();
    clearInterval(timer);
    oscillator.stop();
    await audio.close();
  }
}

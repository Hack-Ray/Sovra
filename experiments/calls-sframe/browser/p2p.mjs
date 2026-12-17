import { fixtureExporter, trackKey } from "./keys.mjs";

const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

export async function waitUntil(predicate, label) {
  const deadline = performance.now() + 10_000;
  while (performance.now() < deadline) {
    const value = await predicate();
    if (value) return value;
    await wait(50);
  }
  throw new Error(`Timed out waiting for ${label}`);
}

export function createVideoFixture() {
  const canvas = document.createElement("canvas");
  canvas.width = 320;
  canvas.height = 180;
  const context = canvas.getContext("2d");
  let x = 0;
  const render = () => {
    context.fillStyle = "navy";
    context.fillRect(0, 0, canvas.width, canvas.height);
    context.fillStyle = "white";
    context.fillRect(x % canvas.width, 50, 25, 25);
    x += 3;
  };
  render();
  const timer = setInterval(render, 1000 / 15);
  return { stream: canvas.captureStream(15), timer };
}

export async function negotiate(sender, receiver) {
  await sender.setLocalDescription(await sender.createOffer());
  await waitUntil(() => sender.iceGatheringState === "complete", "sender ICE");
  await receiver.setRemoteDescription(sender.localDescription);
  await receiver.setLocalDescription(await receiver.createAnswer());
  await waitUntil(() => receiver.iceGatheringState === "complete", "receiver ICE");
  await sender.setRemoteDescription(receiver.localDescription);
}

export function preferCodec(transceiver, track) {
  const mimeType = track.kind === "video" ? "video/VP8" : "audio/opus";
  const codecs = RTCRtpSender.getCapabilities(track.kind).codecs.filter(
    (codec) => codec.mimeType.toLowerCase() === mimeType.toLowerCase(),
  );
  if (codecs.length === 0) throw new Error(`Codec unavailable: ${mimeType}`);
  transceiver.setCodecPreferences(codecs);
}

export async function runP2p() {
  if (!("RTCRtpScriptTransform" in window)) throw new Error("RTCRtpScriptTransform unavailable");
  const sender = new RTCPeerConnection({ iceServers: [] });
  const receiver = new RTCPeerConnection({ iceServers: [] });
  const worker = new Worker(new URL("./worker.mjs", import.meta.url), { type: "module" });
  const audio = new AudioContext();
  const oscillator = audio.createOscillator();
  const destination = audio.createMediaStreamDestination();
  oscillator.connect(destination);
  const { stream: video, timer } = createVideoFixture();
  const incoming = new MediaStream();
  const media = document.createElement("video");
  media.srcObject = incoming;
  media.muted = true;
  media.autoplay = true;
  media.playsInline = true;
  document.body.append(media);
  const stats = new Map();
  let transformError;
  worker.onmessage = ({ data }) => {
    if (data.error) transformError = data.error;
    else if (data.frames === 5) stats.set(`${data.direction}:${data.kind}`, data);
  };
  worker.onerror = () => { transformError = "SFrame worker failed"; };

  const exporter = await fixtureExporter();
  const fixtureKeys = new Map([
    ["audio", await trackKey(exporter, 0, 0)],
    ["video", await trackKey(exporter, 0, 1)],
  ]);
  const attach = (endpoint, direction, kind) => {
    endpoint.transform = new RTCRtpScriptTransform(worker, {
      direction, kind, ...fixtureKeys.get(kind),
    });
  };

  try {
    oscillator.start();
    await audio.resume();
    receiver.ontrack = ({ receiver: endpoint, track }) => {
      attach(endpoint, "receive", track.kind);
      incoming.addTrack(track);
    };
    for (const track of [...destination.stream.getTracks(), ...video.getTracks()]) {
      const transceiver = sender.addTransceiver(track, { direction: "sendonly" });
      preferCodec(transceiver, track);
      attach(transceiver.sender, "send", track.kind);
    }
    await negotiate(sender, receiver);

    const decoded = await waitUntil(async () => {
      if (transformError) throw new Error(transformError);
      if (stats.size !== 4) return;
      const report = await receiver.getStats();
      const reports = [...report.values()];
      const frames = reports.find((entry) => entry.type === "inbound-rtp" && entry.kind === "video");
      const samples = reports.find((entry) => entry.type === "inbound-rtp" && entry.kind === "audio");
      const transport = reports.find((entry) => entry.type === "transport" && entry.selectedCandidatePairId);
      const pair = report.get(transport?.selectedCandidatePairId);
      if (frames?.framesDecoded > 0 && samples?.totalSamplesReceived > 0 && pair) {
        return {
          videoFrames: frames.framesDecoded,
          audioSamples: samples.totalSamplesReceived,
          candidateTypes: [pair.localCandidateId, pair.remoteCandidateId].map(
            (id) => report.get(id)?.candidateType,
          ),
        };
      }
    }, "authenticated and decoded audio/video");
    if (decoded.candidateTypes.some((type) => type !== "host")) {
      throw new Error("Expected a host-to-host ICE path");
    }
    return { ...decoded, transforms: [...stats.values()] };
  } finally {
    sender.close();
    receiver.close();
    worker.terminate();
    oscillator.stop();
    await audio.close();
    for (const track of video.getTracks()) track.stop();
    for (const track of destination.stream.getTracks()) track.stop();
    for (const { key } of fixtureKeys.values()) key.fill(0);
    clearInterval(timer);
    media.remove();
  }
}

document.querySelector("#start").onclick = async (event) => {
  const button = event.currentTarget;
  button.disabled = true;
  const result = document.querySelector("#result");
  delete result.dataset.status;
  result.textContent = "測試執行中";
  try {
    const count = Number(document.querySelector("#participants").value);
    const details = count === 2
      ? await runP2p()
      : await (await import("./meeting.mjs")).runMeeting(count);
    result.textContent = JSON.stringify(details, null, 2);
    result.dataset.status = "pass";
  } catch (error) {
    result.textContent = error.message;
    result.dataset.status = "fail";
  } finally {
    button.disabled = false;
  }
};

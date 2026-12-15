export interface ChatEnvelope {
  readonly id: string;
  readonly group: string;
  readonly sender: string;
  readonly kind: "application";
  readonly epoch: bigint;
  readonly ciphertext: Uint8Array;
}

export interface SendFrame {
  readonly type: "send";
  readonly envelope: ChatEnvelope;
}

export interface AckFrame {
  readonly type: "ack";
  readonly group: string;
  readonly upto: bigint;
}

export interface DeliveryFrame {
  readonly type: "deliver";
  readonly seq: bigint;
  readonly envelope: ChatEnvelope;
}

export interface ChatTransport {
  send(frame: SendFrame): Promise<DeliveryFrame>;
  acknowledge(frame: AckFrame): Promise<void>;
  resume(group: string): Promise<DeliveryFrame[]>;
}

export class InMemoryTransport implements ChatTransport {
  private readonly deliveries = new Map<string, DeliveryFrame[]>();
  private readonly cursors = new Map<string, bigint>();
  private failNext: boolean;
  private readonly latencyMs: number;

  constructor({ failFirst = false, latencyMs = 0 } = {}) {
    this.failNext = failFirst;
    this.latencyMs = latencyMs;
  }

  async send({ envelope }: SendFrame): Promise<DeliveryFrame> {
    const sent = { ...envelope, ciphertext: envelope.ciphertext.slice() };
    if (this.latencyMs > 0) {
      await new Promise<void>((resolve) => setTimeout(resolve, this.latencyMs));
    }
    if (this.failNext) {
      this.failNext = false;
      throw new Error("Chat transport unavailable");
    }

    const log = this.deliveries.get(sent.group) ?? [];
    const previous = log.find(({ envelope }) => envelope.id === sent.id);
    if (previous) {
      const stored = previous.envelope;
      const unchanged = stored.sender === sent.sender && stored.kind === sent.kind &&
        stored.epoch === sent.epoch && stored.ciphertext.length === sent.ciphertext.length &&
        stored.ciphertext.every((byte, index) => byte === sent.ciphertext[index]);
      if (!unchanged) throw new Error("Chat envelope conflict");
      return copyDelivery(previous);
    }

    const delivery = { type: "deliver" as const, seq: BigInt(log.length) + 1n, envelope: sent };
    log.push(delivery);
    this.deliveries.set(sent.group, log);
    return copyDelivery(delivery);
  }

  async acknowledge({ group, upto }: AckFrame): Promise<void> {
    const last = BigInt(this.deliveries.get(group)?.length ?? 0);
    if (upto < 0n || upto > last) throw new Error("Invalid chat cursor");
    if (upto > (this.cursors.get(group) ?? 0n)) this.cursors.set(group, upto);
  }

  async resume(group: string): Promise<DeliveryFrame[]> {
    const cursor = this.cursors.get(group) ?? 0n;
    return (this.deliveries.get(group) ?? []).filter(({ seq }) => seq > cursor).map(copyDelivery);
  }
}

function copyDelivery(delivery: DeliveryFrame): DeliveryFrame {
  const { envelope } = delivery;
  return { ...delivery, envelope: { ...envelope, ciphertext: envelope.ciphertext.slice() } };
}

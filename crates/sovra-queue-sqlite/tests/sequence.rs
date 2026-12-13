use rusqlite::Connection;
use sovra_protocol::{DeviceId, Envelope, EnvelopeKind, Epoch, GroupId, MessageId, Seq};
use sovra_queue::{AppendError, Queue};
use sovra_queue_sqlite::SqliteQueue;

const GROUP: GroupId = GroupId(1);
const A: DeviceId = DeviceId(1);
const B: DeviceId = DeviceId(2);
const C: DeviceId = DeviceId(3);

fn envelope(sender: DeviceId, id: u128, kind: EnvelopeKind) -> Envelope {
    Envelope {
        id: MessageId(id),
        group: GROUP,
        sender,
        kind,
        epoch: Epoch(u64::MAX),
        ciphertext: id.to_be_bytes().to_vec(),
    }
}

fn queue(quota: u32) -> SqliteQueue {
    let connection = Connection::open_in_memory().unwrap();
    connection
        .pragma_update(None, "application_id", 0x5356_5155)
        .unwrap();
    let mut queue = SqliteQueue::from_connection(connection, quota).unwrap();
    for device in [A, B, C] {
        queue.add_member(GROUP, device).unwrap();
    }
    queue
}

#[test]
fn ordered_delivery_survives_one_ack_and_dedup_survives_discard() {
    let mut q = queue(1);
    let application = envelope(A, 1, EnvelopeKind::Application);
    let handshake = envelope(A, 2, EnvelopeKind::Handshake);
    assert_eq!(q.append(application.clone()), Ok(Seq(1)));
    assert_eq!(q.append(handshake.clone()), Ok(Seq(2)));
    assert_eq!(
        q.append(envelope(A, 3, EnvelopeKind::Application)),
        Err(AppendError::QuotaExceeded { device: B })
    );
    assert_eq!(
        q.pending(GROUP, B, 1).unwrap(),
        [(Seq(1), application.clone())]
    );
    q.ack(GROUP, B, Seq(2)).unwrap();
    assert_eq!(
        q.pending(GROUP, C, 2).unwrap(),
        [(Seq(1), application.clone()), (Seq(2), handshake)]
    );
    q.ack(GROUP, C, Seq(2)).unwrap();
    assert_eq!(
        q.append(application),
        Err(AppendError::Duplicate { seq: Seq(1) })
    );
    assert_eq!(
        q.append(envelope(A, 3, EnvelopeKind::Application)),
        Ok(Seq(3))
    );
}

#[test]
fn generated_append_ack_sequences_match_recipients_model() {
    for seed in 0..16u64 {
        let mut q = queue(1_000);
        let mut entropy = seed;
        let mut cursors = [0u64; 3];
        let devices = [A, B, C];
        let mut history = Vec::new();
        for id in 1..=96 {
            entropy = entropy.wrapping_mul(6364136223846793005).wrapping_add(1);
            let actor = ((entropy >> 32) % 3) as usize;
            let head = history.len() as u64;
            let selector = entropy >> 40;
            match selector % 4 {
                0 | 1 => {
                    let kind = if selector.is_multiple_of(5) {
                        EnvelopeKind::Handshake
                    } else {
                        EnvelopeKind::Application
                    };
                    let value = envelope(devices[actor], id, kind);
                    let seq = Seq(head + 1);
                    assert_eq!(q.append(value.clone()), Ok(seq));
                    history.push((seq, value));
                }
                2 => {
                    let upto = (entropy >> 48) % (head + 1);
                    q.ack(GROUP, devices[actor], Seq(upto)).unwrap();
                    cursors[actor] = cursors[actor].max(upto);
                }
                _ => {
                    assert_eq!(
                        q.ack(GROUP, devices[actor], Seq(head + 1)),
                        Err(sovra_queue::QueueError::AckBeyondHead)
                    );
                }
            }
            for (index, device) in devices.into_iter().enumerate() {
                let expected: Vec<_> = history
                    .iter()
                    .filter(|(seq, envelope)| seq.0 > cursors[index] && envelope.sender != device)
                    .cloned()
                    .collect();
                let actual = q.pending(GROUP, device, 1_000).unwrap();
                assert_eq!(
                    actual, expected,
                    "seed {seed}, operation {id}, device {device:?}"
                );
            }
        }
    }
}

#[test]
fn new_device_sees_only_messages_after_join_and_duplicate_join_keeps_cursor() {
    let mut q = queue(100);
    let m1 = envelope(A, 1, EnvelopeKind::Application);
    let m2 = envelope(A, 2, EnvelopeKind::Handshake);
    let d = DeviceId(4);
    q.append(m1.clone()).unwrap();
    q.add_member(GROUP, d).unwrap();
    q.append(m2.clone()).unwrap();
    q.add_member(GROUP, d).unwrap();
    assert_eq!(q.pending(GROUP, d, 10).unwrap(), [(Seq(2), m2)]);
    assert_eq!(q.pending(GROUP, C, 1).unwrap(), [(Seq(1), m1)]);
}

#[test]
fn sending_does_not_acknowledge_an_older_incoming_message() {
    let mut q = queue(100);
    let incoming = envelope(B, 1, EnvelopeKind::Application);
    q.append(incoming.clone()).unwrap();
    q.append(envelope(A, 2, EnvelopeKind::Handshake)).unwrap();
    assert_eq!(q.pending(GROUP, A, 10).unwrap(), [(Seq(1), incoming)]);
}

#[test]
fn recipient_quota_applies_across_groups() {
    let mut q = queue(1);
    let other_group = GroupId(2);
    for member in [A, B] {
        q.add_member(other_group, member).unwrap();
    }
    q.append(envelope(A, 1, EnvelopeKind::Application)).unwrap();
    let shared_id_in_other_group = Envelope {
        group: other_group,
        ..envelope(A, 1, EnvelopeKind::Application)
    };
    assert_eq!(
        q.append(shared_id_in_other_group.clone()),
        Err(AppendError::QuotaExceeded { device: B })
    );
    q.ack(GROUP, B, Seq(1)).unwrap();
    assert_eq!(q.append(shared_id_in_other_group), Ok(Seq(1)));
}

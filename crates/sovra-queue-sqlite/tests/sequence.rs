use rusqlite::Connection;
use sovra_protocol::{DeviceId, Envelope, EnvelopeKind, Epoch, GroupId, MessageId, Seq};
use sovra_queue::{AppendError, AppendOutcome, Queue, QueueError};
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

fn migrate_queue(connection: &Connection) {
    connection
        .execute_batch(concat!(
            include_str!("../../sovra-server/migrations/queue/001_init.sql"),
            include_str!("../../sovra-server/migrations/queue/002_entries.sql"),
            include_str!("../../sovra-server/migrations/queue/003_cold_handoff.sql"),
        ))
        .unwrap();
}

fn queue(quota: u32) -> SqliteQueue {
    let connection = Connection::open_in_memory().unwrap();
    migrate_queue(&connection);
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
    assert_eq!(q.append(application.clone()), Ok(outcome(1, &[])));
    assert_eq!(q.append(handshake.clone()), Ok(outcome(2, &[])));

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
        Err(AppendError::Duplicate {
            outcome: outcome(1, &[])
        })
    );
    assert_eq!(
        q.append(envelope(A, 3, EnvelopeKind::Application)),
        Ok(outcome(3, &[]))
    );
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
fn cold_route_only_applies_to_full_recipient_in_this_group() {
    let mut q = queue(1);
    let other = GroupId(2);
    for device in [A, C] {
        q.add_member(other, device).unwrap();
    }
    q.append(envelope(A, 1, EnvelopeKind::Application)).unwrap();
    q.ack(GROUP, B, Seq(1)).unwrap();
    assert_eq!(
        q.append(envelope(A, 2, EnvelopeKind::Application)),
        Ok(outcome(2, &[C]))
    );
    let another = Envelope {
        group: other,
        ..envelope(A, 1, EnvelopeKind::Application)
    };
    assert_eq!(q.append(another), Ok(outcome(1, &[])));
    assert_eq!(q.pending(GROUP, B, 10).unwrap()[0].0, Seq(2));
    assert_eq!(q.pending(GROUP, C, 10).unwrap().len(), 2);
}

fn outcome(seq: u64, cold: &[DeviceId]) -> AppendOutcome {
    AppendOutcome {
        seq: Seq(seq),
        cold_recipients: cold.to_vec(),
    }
}

#[test]
fn generated_sequences_track_join_remove_deactivate_and_cold_routes() {
    use std::collections::{BTreeMap, BTreeSet};

    let devices = [A, B, C, DeviceId(u128::MAX), DeviceId(5), DeviceId(6)];
    let quota = 2;
    for seed in 1..=32u64 {
        let mut q = queue(quota);
        let mut entropy = seed;
        let mut members = BTreeMap::from([(A, 0), (B, 0), (C, 0)]);
        let mut deactivated = BTreeSet::new();
        let mut history: Vec<(Seq, Envelope, Vec<DeviceId>)> = Vec::new();
        for step in 1..=96 {
            entropy = entropy.wrapping_mul(6364136223846793005).wrapping_add(1);
            let actor = devices[((entropy >> 33) % devices.len() as u64) as usize];
            let head = history.len() as u64;
            match (entropy >> 48) % 8 {
                0..=2 if members.contains_key(&actor) => {
                    let kind = if step % 5 == 0 {
                        EnvelopeKind::Handshake
                    } else {
                        EnvelopeKind::Application
                    };
                    let payload = envelope(actor, step, kind);
                    let cold: Vec<_> = members
                        .iter()
                        .filter_map(|(&device, &cursor)| {
                            if kind != EnvelopeKind::Application || device == actor {
                                return None;
                            }
                            let n = history
                                .iter()
                                .filter(|(seq, message, cold)| {
                                    seq.0 > cursor
                                        && message.sender != device
                                        && message.kind == EnvelopeKind::Application
                                        && !cold.contains(&device)
                                })
                                .count();
                            (n >= quota as usize).then_some(device)
                        })
                        .collect();
                    assert_eq!(q.append(payload.clone()), Ok(outcome(head + 1, &cold)));
                    history.push((Seq(head + 1), payload, cold));
                }
                3 if members.contains_key(&actor) => {
                    let upto = (entropy >> 55) % (head + 1);
                    q.ack(GROUP, actor, Seq(upto)).unwrap();
                    let cursor = members.get_mut(&actor).unwrap();
                    *cursor = (*cursor).max(upto);
                }
                4 => {
                    if deactivated.contains(&actor) {
                        assert_eq!(
                            q.add_member(GROUP, actor),
                            Err(QueueError::DeviceDeactivated)
                        );
                    } else {
                        q.add_member(GROUP, actor).unwrap();
                        members.entry(actor).or_insert(head);
                    }
                }
                5 => {
                    q.remove_member(GROUP, actor).unwrap();
                    members.remove(&actor);
                }
                6 if step > 70 => {
                    q.deactivate(actor).unwrap();
                    members.remove(&actor);
                    deactivated.insert(actor);
                }
                _ if members.contains_key(&actor) => {
                    assert_eq!(
                        q.ack(GROUP, actor, Seq(head + 1)),
                        Err(QueueError::AckBeyondHead)
                    );
                }
                _ => {}
            }
            for device in devices {
                let actual = q.pending(GROUP, device, 100);
                if let Some(&cursor) = members.get(&device) {
                    let expected: Vec<_> = history
                        .iter()
                        .filter(|(seq, message, _)| seq.0 > cursor && message.sender != device)
                        .map(|(seq, message, _)| (*seq, message.clone()))
                        .collect();
                    assert_eq!(
                        actual,
                        Ok(expected),
                        "seed {seed}, step {step}, device {device:?}"
                    );
                } else {
                    assert_eq!(actual, Err(QueueError::NotAMember));
                }
            }
        }
    }
}

#[test]
fn recorded_returns_the_dedup_record_without_appending() {
    let mut q = queue(10);
    let commit = envelope(A, 7, EnvelopeKind::Handshake);
    assert_eq!(q.recorded(GROUP, MessageId(7)), Ok(None));
    q.append(commit.clone()).unwrap();
    let recorded = q.recorded(GROUP, MessageId(7)).unwrap().unwrap();
    assert_eq!(recorded.seq, Seq(1));
    assert!(recorded.matches(&commit));
    assert!(!recorded.matches(&Envelope {
        epoch: Epoch(0),
        ..commit.clone()
    }));
    assert!(!recorded.matches(&Envelope {
        kind: EnvelopeKind::Application,
        ..commit
    }));
    assert_eq!(q.pending(GROUP, B, 10).unwrap().len(), 1);
}

#[test]
fn append_commit_applies_membership_in_the_same_transaction() {
    const D: DeviceId = DeviceId(4);
    let mut q = queue(10);
    q.append(envelope(A, 1, EnvelopeKind::Application)).unwrap();
    let commit = envelope(A, 2, EnvelopeKind::Handshake);
    assert_eq!(
        q.append_commit(commit.clone(), &[D], &[C]),
        Ok(outcome(2, &[]))
    );

    // C's backlog in this group is released; D starts after the commit.
    assert_eq!(q.pending(GROUP, C, 10), Err(QueueError::NotAMember));
    assert_eq!(q.pending(GROUP, D, 10).unwrap(), []);
    let after = envelope(A, 3, EnvelopeKind::Application);
    q.append(after.clone()).unwrap();
    assert_eq!(q.pending(GROUP, D, 10).unwrap(), [(Seq(3), after)]);

    // A resend is answered from the original append and changes nothing.
    q.ack(GROUP, D, Seq(3)).unwrap();
    assert!(matches!(
        q.append_commit(commit, &[C], &[D]),
        Err(AppendError::Duplicate { outcome }) if outcome.seq == Seq(2)
    ));
    assert_eq!(q.pending(GROUP, C, 10), Err(QueueError::NotAMember));
    assert_eq!(q.pending(GROUP, D, 10).unwrap(), []);
}

#[test]
fn append_commit_skips_deactivated_devices_and_rolls_back_as_a_unit() {
    const D: DeviceId = DeviceId(4);
    let mut q = queue(10);
    q.add_member(GROUP, D).unwrap();
    q.deactivate(D).unwrap();
    let commit = envelope(A, 5, EnvelopeKind::Handshake);
    q.append_commit(commit, &[D], &[]).unwrap();
    assert_eq!(q.pending(GROUP, D, 10), Err(QueueError::NotAMember));

    // A sender outside the queue stores neither the commit nor the change.
    let stranger = envelope(DeviceId(9), 6, EnvelopeKind::Handshake);
    assert_eq!(
        q.append_commit(stranger, &[DeviceId(10)], &[B]),
        Err(AppendError::NotAMember)
    );
    assert_eq!(q.recorded(GROUP, MessageId(6)), Ok(None));
    assert_eq!(
        q.pending(GROUP, DeviceId(10), 10),
        Err(QueueError::NotAMember)
    );
    assert_eq!(q.pending(GROUP, B, 10).unwrap().len(), 1);
}

#[test]
fn handshakes_after_lists_commit_positions_still_in_the_queue() {
    let mut q = queue(10);
    q.append(envelope(A, 1, EnvelopeKind::Application)).unwrap();
    q.append(envelope(A, 2, EnvelopeKind::Handshake)).unwrap();
    q.append(envelope(A, 3, EnvelopeKind::Application)).unwrap();
    q.append(envelope(A, 4, EnvelopeKind::Handshake)).unwrap();
    assert_eq!(q.handshakes_after(GROUP, Seq(0)), Ok(vec![Seq(2), Seq(4)]));
    assert_eq!(q.handshakes_after(GROUP, Seq(2)), Ok(vec![Seq(4)]));
    assert_eq!(q.handshakes_after(GROUP, Seq(4)), Ok(vec![]));
    // A commit every other device has acknowledged is pruned; positions
    // still pending for C keep theirs.
    q.ack(GROUP, B, Seq(4)).unwrap();
    q.ack(GROUP, C, Seq(1)).unwrap();
    assert_eq!(q.handshakes_after(GROUP, Seq(1)), Ok(vec![Seq(2), Seq(4)]));
}

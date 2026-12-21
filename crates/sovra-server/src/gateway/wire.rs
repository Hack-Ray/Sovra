//! JSON text encoding of gateway frames (docs/gateway.md).
//!
//! IDs are hyphenated UUID strings, as on the directory routes. Sequence
//! numbers and epochs are decimal strings so JavaScript can read them as
//! `BigInt`. Byte fields are arrays of numbers. Errors carry no frame data.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sovra_ports::server::{
    ChallengeNonce, DeviceSignature, Frame, Notice, PushCommand, PushReminder, Refusal,
    SendRejection, SessionToken,
};
use sovra_protocol::{DeviceId, Envelope, EnvelopeKind, Epoch, GroupId, MessageId, Seq};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeError;

pub fn encode(frame: &Frame) -> String {
    serde_json::to_string(&Wire::from(frame)).expect("gateway frames always serialize")
}

pub fn decode(text: &str) -> Result<Frame, DecodeError> {
    let wire: Wire = serde_json::from_str(text).map_err(|_| DecodeError)?;
    wire.try_into()
}

#[derive(Clone, Copy)]
struct Decimal(u64);

impl Serialize for Decimal {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0.to_string())
    }
}

impl<'de> Deserialize<'de> for Decimal {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(serde::de::Error::custom("expected a decimal string"));
        }
        text.parse()
            .map(Decimal)
            .map_err(|_| serde::de::Error::custom("decimal out of range"))
    }
}

#[derive(Serialize, Deserialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum WireKind {
    Handshake,
    Application,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireEnvelope {
    id: Uuid,
    group: Uuid,
    sender: Uuid,
    kind: WireKind,
    epoch: Decimal,
    ciphertext: Vec<u8>,
}

#[derive(Serialize, Deserialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum WireRefusal {
    Unauthorized,
    Busy,
    Invalid,
    Replaced,
    Unavailable,
    Deactivated,
}

#[derive(Serialize, Deserialize, Clone, Copy)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum WireNotice {
    InactiveDevice {
        device: Uuid,
        day: u32,
        deactivate_at: Decimal,
    },
    BacklogCleared {
        group: Uuid,
        upto: Decimal,
        rejoin: bool,
    },
    RemovalNeeded {
        group: Uuid,
        device: Uuid,
    },
}

impl From<Notice> for WireNotice {
    fn from(notice: Notice) -> Self {
        match notice {
            Notice::InactiveDevice {
                device,
                day,
                deactivate_at,
            } => Self::InactiveDevice {
                device: uuid(device.0),
                day,
                deactivate_at: Decimal(deactivate_at),
            },
            Notice::BacklogCleared {
                group,
                upto,
                rejoin,
            } => Self::BacklogCleared {
                group: uuid(group.0),
                upto: Decimal(upto.0),
                rejoin,
            },
            Notice::RemovalNeeded { group, device } => Self::RemovalNeeded {
                group: uuid(group.0),
                device: uuid(device.0),
            },
        }
    }
}

impl From<WireNotice> for Notice {
    fn from(notice: WireNotice) -> Self {
        match notice {
            WireNotice::InactiveDevice {
                device,
                day,
                deactivate_at,
            } => Self::InactiveDevice {
                device: DeviceId(device.as_u128()),
                day,
                deactivate_at: deactivate_at.0,
            },
            WireNotice::BacklogCleared {
                group,
                upto,
                rejoin,
            } => Self::BacklogCleared {
                group: GroupId(group.as_u128()),
                upto: Seq(upto.0),
                rejoin,
            },
            WireNotice::RemovalNeeded { group, device } => Self::RemovalNeeded {
                group: GroupId(group.as_u128()),
                device: DeviceId(device.as_u128()),
            },
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
enum WireRejection {
    NotAMember,
    MessageIdConflict,
    InvalidCommit,
    Unavailable,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum Wire {
    Authenticate {
        session: Uuid,
        device: Uuid,
        signature: Vec<u8>,
    },
    Send {
        envelope: WireEnvelope,
    },
    Commit {
        envelope: WireEnvelope,
        add: Vec<Uuid>,
        remove: Vec<Uuid>,
    },
    Resume {
        group: Uuid,
    },
    Ack {
        group: Uuid,
        upto: Decimal,
    },
    AckNotice {
        notice: WireNotice,
    },
    Challenge {
        nonce: Vec<u8>,
    },
    Subscribe {
        endpoint: String,
    },
    Unsubscribe,
    Schedule {
        at: Decimal,
        ciphertext: Vec<u8>,
    },
    PushSaved,
    FetchReminder,
    AckReminder {
        id: Decimal,
    },
    PushReminder {
        id: Option<Decimal>,
        ciphertext: Option<Vec<u8>>,
    },
    Ready,
    Accepted {
        id: Uuid,
        seq: Decimal,
    },
    Rejected {
        id: Uuid,
        reason: WireRejection,
    },
    Conflict {
        id: Uuid,
        current: Decimal,
    },
    Deliver {
        seq: Decimal,
        epoch_bound: Decimal,
        envelope: WireEnvelope,
    },
    NotMember {
        group: Uuid,
    },
    Notice {
        notice: WireNotice,
    },
    Refused {
        reason: WireRefusal,
    },
}

fn uuid(id: u128) -> Uuid {
    Uuid::from_u128(id)
}

fn devices(ids: &[DeviceId]) -> Vec<Uuid> {
    ids.iter().map(|device| uuid(device.0)).collect()
}

impl From<&Envelope> for WireEnvelope {
    fn from(envelope: &Envelope) -> Self {
        Self {
            id: uuid(envelope.id.0),
            group: uuid(envelope.group.0),
            sender: uuid(envelope.sender.0),
            kind: match envelope.kind {
                EnvelopeKind::Handshake => WireKind::Handshake,
                EnvelopeKind::Application => WireKind::Application,
            },
            epoch: Decimal(envelope.epoch.0),
            ciphertext: envelope.ciphertext.clone(),
        }
    }
}

impl From<WireEnvelope> for Envelope {
    fn from(envelope: WireEnvelope) -> Self {
        Self {
            id: MessageId(envelope.id.as_u128()),
            group: GroupId(envelope.group.as_u128()),
            sender: DeviceId(envelope.sender.as_u128()),
            kind: match envelope.kind {
                WireKind::Handshake => EnvelopeKind::Handshake,
                WireKind::Application => EnvelopeKind::Application,
            },
            epoch: Epoch(envelope.epoch.0),
            ciphertext: envelope.ciphertext,
        }
    }
}

impl From<&Frame> for Wire {
    fn from(frame: &Frame) -> Self {
        match frame {
            Frame::Authenticate {
                session,
                device,
                signature,
            } => Self::Authenticate {
                session: Uuid::from_bytes(session.0),
                device: uuid(device.0),
                signature: signature.0.to_vec(),
            },
            Frame::Send(envelope) => Self::Send {
                envelope: envelope.into(),
            },
            Frame::Commit {
                envelope,
                add,
                remove,
            } => Self::Commit {
                envelope: envelope.into(),
                add: devices(add),
                remove: devices(remove),
            },
            Frame::Resume { group } => Self::Resume {
                group: uuid(group.0),
            },
            Frame::Ack { group, upto } => Self::Ack {
                group: uuid(group.0),
                upto: Decimal(upto.0),
            },
            Frame::AckNotice(notice) => Self::AckNotice {
                notice: (*notice).into(),
            },
            Frame::Notice(notice) => Self::Notice {
                notice: (*notice).into(),
            },
            Frame::Challenge(nonce) => Self::Challenge {
                nonce: nonce.0.to_vec(),
            },
            Frame::Push(PushCommand::Subscribe(endpoint)) => Self::Subscribe {
                endpoint: endpoint.clone(),
            },
            Frame::Push(PushCommand::Unsubscribe) => Self::Unsubscribe,
            Frame::Push(PushCommand::Schedule { at, ciphertext }) => Self::Schedule {
                at: Decimal(*at),
                ciphertext: ciphertext.clone(),
            },
            Frame::PushSaved => Self::PushSaved,
            Frame::Push(PushCommand::FetchReminder) => Self::FetchReminder,
            Frame::Push(PushCommand::AckReminder(id)) => Self::AckReminder { id: Decimal(*id) },
            Frame::PushReminder(reminder) => Self::PushReminder {
                id: reminder.as_ref().map(|value| Decimal(value.id)),
                ciphertext: reminder.as_ref().map(|value| value.ciphertext.clone()),
            },
            Frame::Ready => Self::Ready,
            Frame::Accepted { id, seq } => Self::Accepted {
                id: uuid(id.0),
                seq: Decimal(seq.0),
            },
            Frame::Rejected { id, reason } => Self::Rejected {
                id: uuid(id.0),
                reason: match reason {
                    SendRejection::NotAMember => WireRejection::NotAMember,
                    SendRejection::MessageIdConflict => WireRejection::MessageIdConflict,
                    SendRejection::InvalidCommit => WireRejection::InvalidCommit,
                    SendRejection::Unavailable => WireRejection::Unavailable,
                },
            },
            Frame::Conflict { id, current } => Self::Conflict {
                id: uuid(id.0),
                current: Decimal(current.0),
            },
            Frame::Deliver {
                seq,
                epoch_bound,
                envelope,
            } => Self::Deliver {
                seq: Decimal(seq.0),
                epoch_bound: Decimal(epoch_bound.0),
                envelope: envelope.into(),
            },
            Frame::NotMember { group } => Self::NotMember {
                group: uuid(group.0),
            },
            Frame::Refused(refusal) => Self::Refused {
                reason: match refusal {
                    Refusal::Unauthorized => WireRefusal::Unauthorized,
                    Refusal::Busy => WireRefusal::Busy,
                    Refusal::Invalid => WireRefusal::Invalid,
                    Refusal::Replaced => WireRefusal::Replaced,
                    Refusal::Unavailable => WireRefusal::Unavailable,
                    Refusal::Deactivated => WireRefusal::Deactivated,
                },
            },
        }
    }
}

fn device_ids(ids: Vec<Uuid>) -> Vec<DeviceId> {
    ids.into_iter().map(|id| DeviceId(id.as_u128())).collect()
}

impl TryFrom<Wire> for Frame {
    type Error = DecodeError;

    fn try_from(wire: Wire) -> Result<Self, DecodeError> {
        Ok(match wire {
            Wire::Authenticate {
                session,
                device,
                signature,
            } => Self::Authenticate {
                session: SessionToken(session.into_bytes()),
                device: DeviceId(device.as_u128()),
                signature: DeviceSignature(signature.try_into().map_err(|_| DecodeError)?),
            },
            Wire::Send { envelope } => Self::Send(envelope.into()),
            Wire::Commit {
                envelope,
                add,
                remove,
            } => Self::Commit {
                envelope: envelope.into(),
                add: device_ids(add),
                remove: device_ids(remove),
            },
            Wire::Resume { group } => Self::Resume {
                group: GroupId(group.as_u128()),
            },
            Wire::Ack { group, upto } => Self::Ack {
                group: GroupId(group.as_u128()),
                upto: Seq(upto.0),
            },
            Wire::AckNotice { notice } => Self::AckNotice(notice.into()),
            Wire::Notice { notice } => Self::Notice(notice.into()),
            Wire::Challenge { nonce } => {
                Self::Challenge(ChallengeNonce(nonce.try_into().map_err(|_| DecodeError)?))
            }
            Wire::Subscribe { endpoint } => Self::Push(PushCommand::Subscribe(endpoint)),
            Wire::Unsubscribe => Self::Push(PushCommand::Unsubscribe),
            Wire::Schedule { at, ciphertext } => Self::Push(PushCommand::Schedule {
                at: at.0,
                ciphertext,
            }),
            Wire::PushSaved => Self::PushSaved,
            Wire::FetchReminder => Self::Push(PushCommand::FetchReminder),
            Wire::AckReminder { id } => Self::Push(PushCommand::AckReminder(id.0)),
            Wire::PushReminder { id, ciphertext } => Self::PushReminder(match (id, ciphertext) {
                (Some(id), Some(ciphertext)) => Some(PushReminder {
                    id: id.0,
                    ciphertext,
                }),
                (None, None) => None,
                _ => return Err(DecodeError),
            }),
            Wire::Ready => Self::Ready,
            Wire::Accepted { id, seq } => Self::Accepted {
                id: MessageId(id.as_u128()),
                seq: Seq(seq.0),
            },
            Wire::Rejected { id, reason } => Self::Rejected {
                id: MessageId(id.as_u128()),
                reason: match reason {
                    WireRejection::NotAMember => SendRejection::NotAMember,
                    WireRejection::MessageIdConflict => SendRejection::MessageIdConflict,
                    WireRejection::InvalidCommit => SendRejection::InvalidCommit,
                    WireRejection::Unavailable => SendRejection::Unavailable,
                },
            },
            Wire::Conflict { id, current } => Self::Conflict {
                id: MessageId(id.as_u128()),
                current: Epoch(current.0),
            },
            Wire::Deliver {
                seq,
                epoch_bound,
                envelope,
            } => Self::Deliver {
                seq: Seq(seq.0),
                epoch_bound: Epoch(epoch_bound.0),
                envelope: envelope.into(),
            },
            Wire::NotMember { group } => Self::NotMember {
                group: GroupId(group.as_u128()),
            },
            Wire::Refused { reason } => Self::Refused(match reason {
                WireRefusal::Unauthorized => Refusal::Unauthorized,
                WireRefusal::Busy => Refusal::Busy,
                WireRefusal::Invalid => Refusal::Invalid,
                WireRefusal::Replaced => Refusal::Replaced,
                WireRefusal::Unavailable => Refusal::Unavailable,
                WireRefusal::Deactivated => Refusal::Deactivated,
            }),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_round_trip() {
        let envelope = Envelope {
            id: MessageId(1),
            group: GroupId(2),
            sender: DeviceId(3),
            kind: EnvelopeKind::Handshake,
            epoch: Epoch(u64::MAX),
            ciphertext: vec![0, 1, 255],
        };
        let frames = [
            Frame::Authenticate {
                session: SessionToken([9; 16]),
                device: DeviceId(4),
                signature: DeviceSignature([8; 64]),
            },
            Frame::Commit {
                envelope: envelope.clone(),
                add: vec![DeviceId(5)],
                remove: vec![DeviceId(6)],
            },
            Frame::Deliver {
                seq: Seq(7),
                epoch_bound: Epoch(8),
                envelope,
            },
            Frame::Challenge(ChallengeNonce([1; 32])),
            Frame::Refused(Refusal::Busy),
            Frame::Refused(Refusal::Deactivated),
            Frame::Notice(Notice::InactiveDevice {
                device: DeviceId(9),
                day: 60,
                deactivate_at: u64::MAX,
            }),
            Frame::Notice(Notice::RemovalNeeded {
                group: GroupId(2),
                device: DeviceId(9),
            }),
            Frame::AckNotice(Notice::BacklogCleared {
                group: GroupId(2),
                upto: Seq(7),
                rejoin: true,
            }),
            Frame::Push(PushCommand::Subscribe(String::new())),
            Frame::Push(PushCommand::Unsubscribe),
            Frame::Push(PushCommand::Schedule {
                at: 42,
                ciphertext: vec![0; 16],
            }),
            Frame::PushSaved,
            Frame::Ready,
        ];
        for frame in frames {
            assert_eq!(decode(&encode(&frame)), Ok(frame));
        }
    }

    #[test]
    fn sequence_numbers_are_decimal_strings() {
        let text = encode(&Frame::Accepted {
            id: MessageId(1),
            seq: Seq(9_007_199_254_740_993),
        });
        assert!(text.contains(r#""seq":"9007199254740993""#), "{text}");
        assert_eq!(
            decode(r#"{"type":"ack","group":"00000000-0000-0000-0000-000000000001","upto":5}"#),
            Err(DecodeError)
        );
        assert_eq!(
            decode(r#"{"type":"ack","group":"00000000-0000-0000-0000-000000000001","upto":"+5"}"#),
            Err(DecodeError)
        );
    }

    #[test]
    fn notices_use_the_documented_shape() {
        let text = encode(&Frame::Notice(Notice::BacklogCleared {
            group: GroupId(1),
            upto: Seq(42),
            rejoin: true,
        }));
        assert_eq!(
            text,
            concat!(
                r#"{"type":"notice","notice":{"kind":"backlog_cleared","#,
                r#""group":"00000000-0000-0000-0000-000000000001","upto":"42","rejoin":true}}"#
            )
        );
        assert_eq!(
            encode(&Frame::Refused(Refusal::Deactivated)),
            r#"{"type":"refused","reason":"deactivated"}"#
        );
    }

    #[test]
    fn short_signatures_are_rejected() {
        let text = r#"{"type":"authenticate","session":"00000000-0000-0000-0000-000000000001",
            "device":"00000000-0000-0000-0000-000000000002","signature":[1,2,3]}"#;
        assert_eq!(decode(text), Err(DecodeError));
    }
}

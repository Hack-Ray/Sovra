//! Inactivity rules for one persona's devices (ADR-0002).
//!
//! Pure decisions: the caller supplies the persona's active devices and
//! applies the result in the transaction that read them, so two devices that
//! expire together are never both deactivated.

use sovra_protocol::DeviceId;

pub const DAY_SECS: u64 = 86_400;

/// Days without contact after which a device is deactivated.
pub const DEACTIVATE_AFTER_DAYS: u32 = 90;

/// Days without contact at which the persona's other devices are reminded.
pub const REMINDER_DAYS: [u32; 3] = [60, 80, 89];

const FINAL_REMINDER: u32 = REMINDER_DAYS[2];

/// The latest reminder recorded during the current absence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Reminded {
    pub day: u32,
    pub at: u64,
}

/// One active device. Times are seconds since the Unix epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Activity {
    pub device: DeviceId,
    pub last_seen: u64,
    pub reminded: Option<Reminded>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    /// Remind the persona's other devices, and record the reminder even when
    /// there are none. `deactivate_at` is the earliest deactivation time.
    Remind {
        device: DeviceId,
        day: u32,
        deactivate_at: u64,
    },
    Deactivate(DeviceId),
    /// The persona's last active device stays active; only its backlog goes.
    ClearBacklog(DeviceId),
}

/// Review all active devices of one persona.
///
/// Skipped reminder days collapse into the latest one. A device expires only
/// when the final reminder is also a full day old. That day is wall-clock
/// time: a device first reminded after an outage still has a day to return,
/// but an outage that starts after the final reminder uses the day up.
pub fn review(devices: &[Activity], now: u64) -> Vec<Decision> {
    let mut decisions = Vec::new();
    let mut expired = Vec::new();
    for activity in devices {
        let absent_days = now.saturating_sub(activity.last_seen) / DAY_SECS;
        let reminded = activity.reminded;
        let warned = reminded.is_some_and(|reminded| {
            reminded.day >= FINAL_REMINDER && now.saturating_sub(reminded.at) >= DAY_SECS
        });
        if absent_days >= u64::from(DEACTIVATE_AFTER_DAYS) && warned {
            expired.push(activity);
            continue;
        }
        let due = REMINDER_DAYS
            .into_iter()
            .rev()
            .find(|day| absent_days >= u64::from(*day));
        if let Some(day) = due.filter(|day| reminded.is_none_or(|reminded| *day > reminded.day)) {
            let mut deactivate_at = activity
                .last_seen
                .saturating_add(u64::from(DEACTIVATE_AFTER_DAYS) * DAY_SECS);
            if day == FINAL_REMINDER {
                deactivate_at = deactivate_at.max(now.saturating_add(DAY_SECS));
            }
            decisions.push(Decision::Remind {
                device: activity.device,
                day,
                deactivate_at,
            });
        }
    }
    // Longest absent first, so the most recently seen device survives.
    expired.sort_by_key(|activity| (activity.last_seen, activity.device));
    let mut active = devices.len();
    for activity in expired {
        if active > 1 {
            active -= 1;
            decisions.push(Decision::Deactivate(activity.device));
        } else {
            decisions.push(Decision::ClearBacklog(activity.device));
        }
    }
    decisions
}

#[cfg(test)]
mod tests {
    use super::*;

    const START: u64 = 1_000_000;
    const A: DeviceId = DeviceId(1);
    const B: DeviceId = DeviceId(2);
    const C: DeviceId = DeviceId(3);

    fn day(days: u64) -> u64 {
        START + days * DAY_SECS
    }

    fn seen(device: DeviceId, last_seen: u64) -> Activity {
        Activity {
            device,
            last_seen,
            reminded: None,
        }
    }

    fn warned(device: DeviceId, last_seen: u64, at: u64) -> Activity {
        Activity {
            reminded: Some(Reminded { day: 89, at }),
            ..seen(device, last_seen)
        }
    }

    #[test]
    fn hourly_reviews_remind_once_per_threshold_then_deactivate_on_day_90() {
        let mut absent = seen(A, START);
        let mut events = vec![];
        for hour in 0..=91 * 24 {
            let now = START + hour * 3_600;
            for decision in review(&[absent, seen(B, now)], now) {
                if let Decision::Remind {
                    day: reminded,
                    deactivate_at,
                    ..
                } = decision
                {
                    assert_eq!(deactivate_at, day(90));
                    absent.reminded = Some(Reminded {
                        day: reminded,
                        at: now,
                    });
                }
                events.push((hour, decision));
                if decision == Decision::Deactivate(A) {
                    assert_eq!(
                        events.iter().map(|(hour, _)| *hour).collect::<Vec<_>>(),
                        [60 * 24, 80 * 24, 89 * 24, 90 * 24]
                    );
                    return;
                }
            }
        }
        panic!("never deactivated");
    }

    #[test]
    fn a_threshold_is_not_reached_a_second_early() {
        assert_eq!(review(&[seen(A, START)], day(60) - 1), []);
        let nearly = warned(A, START, day(89));
        assert_eq!(review(&[nearly, seen(B, day(90))], day(90) - 1), []);
    }

    #[test]
    fn skipped_thresholds_collapse_and_day_90_still_waits_for_notice() {
        let devices = |at| [seen(A, START), seen(B, at)];
        assert_eq!(
            review(&devices(day(85)), day(85)),
            [Decision::Remind {
                device: A,
                day: 80,
                deactivate_at: day(90)
            }]
        );
        assert_eq!(
            review(&devices(day(200)), day(200)),
            [Decision::Remind {
                device: A,
                day: 89,
                deactivate_at: day(201)
            }]
        );
        let after = |now| review(&[warned(A, START, day(200)), seen(B, now)], now);
        assert_eq!(after(day(201) - 1), []);
        assert_eq!(after(day(201)), [Decision::Deactivate(A)]);
    }

    #[test]
    fn the_most_recently_seen_of_several_expired_devices_survives() {
        let at = day(89);
        assert_eq!(
            review(
                &[
                    warned(B, START - 1, at),
                    warned(C, START, at),
                    warned(A, START, at)
                ],
                day(90)
            ),
            [
                Decision::Deactivate(B),
                Decision::Deactivate(A),
                Decision::ClearBacklog(C)
            ]
        );
        assert_eq!(
            review(
                &[warned(A, START, at), warned(B, START, at), seen(C, day(90))],
                day(90)
            ),
            [Decision::Deactivate(A), Decision::Deactivate(B)]
        );
    }

    #[test]
    fn a_clock_that_steps_back_never_counts_as_absence() {
        assert_eq!(review(&[seen(A, day(500)), seen(B, START)], START), []);
    }
}

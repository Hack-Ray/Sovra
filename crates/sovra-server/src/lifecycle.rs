//! The hourly inactivity review (ADR-0002): reminders, deactivation after 90
//! days, and releasing the backlog of a persona's last active device.
//!
//! Decisions commit in the metadata database first. The queue is a separate
//! file and follows with bounded, repeatable steps, so a crash or a queue
//! failure at any point is finished by a later call.

use sovra_directory_sqlite::{ClearedBacklog, DirectoryError, Review, SqliteDirectory};
use sovra_queue::{Queue, QueueError};

/// Review every persona once. Deactivated devices are queued for
/// `registry::apply_queue_revocations`; recorded backlog releases for
/// `release_cleared_backlogs`. A persona or device that fails is counted and
/// left for the next review.
pub fn review_devices(
    directory: &mut SqliteDirectory,
    queue: &impl Queue,
) -> Result<Review, DirectoryError> {
    let mut review = directory.review_activity()?;
    let mut failed = 0;
    review.clear.retain(|&device| {
        let Ok(backlog) = queue.backlog(device) else {
            failed += 1;
            return false;
        };
        if backlog.is_empty() {
            return false;
        }
        let cleared: Vec<_> = backlog
            .into_iter()
            .map(|entry| ClearedBacklog {
                group: entry.group,
                upto: entry.upto,
                rejoin: entry.handshake,
            })
            .collect();
        directory
            .record_cleared(device, &cleared)
            .unwrap_or_else(|_| {
                failed += 1;
                false
            })
    });
    review.failed += failed;
    Ok(review)
}

/// Release the recorded backlogs in the queue. Each release stops at the
/// position recorded while the device was away, so running it after the device
/// returned never takes a newer message.
pub fn release_cleared_backlogs(
    directory: &mut SqliteDirectory,
    queue: &mut impl Queue,
) -> Result<(), QueueError> {
    let pending = directory
        .unreleased_backlogs()
        .map_err(|_| QueueError::Unavailable)?;
    let mut result = Ok(());
    for (device, cleared) in pending {
        match queue.release_backlog(cleared.group, device, cleared.upto) {
            // Removed from the group since, or a queue file that was replaced
            // and no longer holds these entries: nothing is left to release.
            Ok(()) | Err(QueueError::NotAMember | QueueError::AckBeyondHead) => {}
            Err(error) => {
                result = Err(error);
                continue;
            }
        }
        if directory.confirm_released(device, cleared).is_err() {
            result = Err(QueueError::Unavailable);
        }
    }
    result
}

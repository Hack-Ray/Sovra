use super::*;

pub(super) fn has_storage_state(connection: &Connection) -> Result<bool, QueueError> {
    connection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM queue_cold WHERE state != 'pending')",
            [],
            |row| row.get(0),
        )
        .map_err(io_error)
}

pub(super) fn schedule(
    connection: &Connection,
    group: &[u8; 16],
    seq: i64,
) -> Result<(), QueueError> {
    connection
        .execute(
            "INSERT INTO queue_cold (group_id, seq, state)
             SELECT ?1, ?2, 'pending'
             WHERE EXISTS (SELECT 1 FROM queue_overflow WHERE group_id = ?1 AND seq = ?2)",
            params![group, seq],
        )
        .map_err(io_error)?;
    Ok(())
}

pub(super) fn next_job(
    connection: &Connection,
    last: Option<ColdKey>,
) -> Result<Option<ColdKey>, QueueError> {
    fn decode(row: &Row<'_>) -> rusqlite::Result<ColdKey> {
        Ok(ColdKey {
            group: GroupId(u128::from_be_bytes(row.get(0)?)),
            seq: Seq(row.get(1)?),
        })
    }

    let mut query = connection
        .prepare_cached(
            "SELECT group_id, seq FROM queue_cold
             WHERE state != 'confirmed' AND (group_id, seq) > (?1, ?2)
             ORDER BY group_id, seq LIMIT 1",
        )
        .map_err(io_error)?;
    if let Some(last) = last {
        let result = query
            .query_row(params![last.group.0.to_be_bytes(), last.seq.0], decode)
            .optional()
            .map_err(io_error)?;
        if result.is_some() {
            return Ok(result);
        }
    }
    query
        .query_row(params![[0_u8; 16], 0_i64], decode)
        .optional()
        .map_err(io_error)
}

pub(super) fn start_upload(connection: &Connection, key: ColdKey) -> Result<(), QueueError> {
    connection
        .execute(
            "UPDATE queue_cold SET state = 'uploading'
             WHERE group_id = ?1 AND seq = ?2 AND state = 'pending'",
            params![key.group.0.to_be_bytes(), key.seq.0],
        )
        .map_err(io_error)?;
    Ok(())
}

pub(super) fn perform(
    connection: &Connection,
    storage: &dyn ColdStorage,
    key: ColdKey,
) -> Result<(), QueueError> {
    let state: Option<String> = connection
        .query_row(
            "SELECT state FROM queue_cold WHERE group_id = ?1 AND seq = ?2",
            params![key.group.0.to_be_bytes(), key.seq.0],
            |row| row.get(0),
        )
        .optional()
        .map_err(io_error)?;
    match state.as_deref() {
        Some("uploading") => confirm(connection, storage, key),
        Some("retired") => delete(connection, storage, key),
        Some("confirmed") | None => Ok(()),
        _ => Err(QueueError::Unavailable),
    }
}

fn confirm(
    connection: &Connection,
    storage: &dyn ColdStorage,
    key: ColdKey,
) -> Result<(), QueueError> {
    let group = key.group.0.to_be_bytes();
    let ciphertext: Vec<u8> = connection
        .query_row(
            "SELECT ciphertext FROM queue_application WHERE group_id = ?1 AND seq = ?2",
            params![group, key.seq.0],
            |row| row.get(0),
        )
        .map_err(io_error)?;
    storage
        .put_once(key, &ciphertext)
        .map_err(|_| QueueError::Unavailable)?;
    connection
        .execute(
            "UPDATE queue_cold SET state = 'confirmed' WHERE group_id = ?1 AND seq = ?2",
            params![group, key.seq.0],
        )
        .map_err(io_error)?;
    release_local_payloads(connection, &group, Some(key.seq))
}

pub(super) fn release_local_payloads(
    connection: &Connection,
    group: &[u8; 16],
    seq: Option<Seq>,
) -> Result<(), QueueError> {
    let (first, last) = seq.map_or((1, i64::MAX as u64), |seq| (seq.0, seq.0));
    connection
        .execute(
            "UPDATE queue_application AS entry SET ciphertext = NULL
             WHERE entry.group_id = ?1 AND entry.seq BETWEEN ?2 AND ?3
               AND entry.ciphertext IS NOT NULL
               AND EXISTS (
                   SELECT 1 FROM queue_cold AS job
                   WHERE job.group_id = entry.group_id AND job.seq = entry.seq
                     AND job.state = 'confirmed'
               )
               AND NOT EXISTS (
                   SELECT 1 FROM queue_members AS recipient
                   WHERE recipient.group_id = entry.group_id
                     AND recipient.cursor < entry.seq AND recipient.device_id != entry.sender
                     AND NOT EXISTS (
                         SELECT 1 FROM queue_overflow AS deferred
                         WHERE deferred.group_id = entry.group_id AND deferred.seq = entry.seq
                           AND deferred.device_id = recipient.device_id
                     )
               )",
            params![group, first, last],
        )
        .map_err(io_error)?;
    Ok(())
}

pub(super) fn retire_finished(connection: &Connection, group: &[u8; 16]) -> Result<(), QueueError> {
    for action in [
        "DELETE FROM queue_cold AS job WHERE job.state = 'pending'",
        "UPDATE queue_cold AS job SET state = 'retired' WHERE job.state IN ('uploading', 'confirmed')",
    ] {
        connection
            .execute(
                &format!(
                    "{action} AND job.group_id = ?1 AND NOT EXISTS (
                         SELECT 1 FROM queue_overflow AS deferred
                         WHERE deferred.group_id = job.group_id AND deferred.seq = job.seq
                     )"
                ),
                [group],
            )
            .map_err(io_error)?;
    }
    Ok(())
}

fn delete(
    connection: &Connection,
    storage: &dyn ColdStorage,
    key: ColdKey,
) -> Result<(), QueueError> {
    storage.delete(key).map_err(|_| QueueError::Unavailable)?;
    connection
        .execute(
            "DELETE FROM queue_cold WHERE group_id = ?1 AND seq = ?2",
            params![key.group.0.to_be_bytes(), key.seq.0],
        )
        .map_err(io_error)?;
    Ok(())
}

// SPDX-License-Identifier: GPL-3.0-or-later
//! Recovery clock plausibility, independent of the executor's renewal rule.
#![allow(clippy::unwrap_used)]

use super::*;

fn fixture() -> (tempfile::TempDir, Queue, Claim) {
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".ci-work/queue-future-recovery");
    std::fs::create_dir_all(&base).unwrap();
    let scratch = crate::test_support::tempdir_in(base).unwrap();
    let queue = Queue::new(scratch.path().join("private/queue.json"));
    let payload = QueuePayload {
        source: "synthetic source".into(),
        destination: "synthetic destination".into(),
        account: None,
        password: None,
        error: None,
    };
    queue.add(JobType::Download, &payload).unwrap();
    let claim = queue.claim_next("synthetic-run").unwrap().unwrap();
    (scratch, queue, claim)
}

#[test]
fn recovery_clock_window_keeps_both_boundaries_and_ownership_rule() {
    let (_scratch, _queue, claim) = fixture();
    let now = timestamp("2027-01-01T12:00:00Z").unwrap();
    let mut item = claim.item.clone();
    for (heartbeat, recover_live, owner_live) in [
        ("2027-01-01T11:54:59Z", false, false),
        ("2027-01-01T11:55:00Z", true, true),
        ("2027-01-01T12:00:00Z", true, true),
        ("2027-01-01T12:05:00Z", true, true),
        ("2027-01-01T12:05:01Z", false, true),
        ("2027-01-02T12:00:00Z", false, true),
    ] {
        item.heartbeat_iso = Some(heartbeat.into());
        assert_eq!(
            Queue::recovery_live(&item, now).unwrap(),
            recover_live,
            "{heartbeat}"
        );
        assert_eq!(Queue::live(&item, now).unwrap(), owner_live, "{heartbeat}");
    }
}

#[test]
fn implausible_future_recovery_requires_the_execution_lock() {
    let (_scratch, queue, claim) = fixture();
    let now = timestamp("2027-01-01T12:00:00Z").unwrap();
    let mut item = claim.item.clone();
    let id = item.id.clone();
    item.heartbeat_iso = Some("2027-01-02T12:00:00Z".into());
    let mut data = QueueData { items: vec![item] };
    assert!(queue.recover_locked(&mut data, now).unwrap().is_empty());
    assert_eq!(data.items[0].status, JobStatus::Active);
    assert_eq!(data.items[0].run_id.as_deref(), Some("synthetic-run"));
    assert_eq!(
        data.items[0].heartbeat_iso.as_deref(),
        Some("2027-01-02T12:00:00Z")
    );
    drop(claim);
    assert_eq!(queue.recover_locked(&mut data, now).unwrap(), vec![id]);
    assert_eq!(data.items[0].status, JobStatus::Interrupted);
    assert!(data.items[0].run_id.is_none());
    assert!(data.items[0].heartbeat_iso.is_none());
    assert!(data.items[0].finished_iso.is_none());
    assert_eq!(data.items[0].lease_epoch, 1);
    assert!(queue.recover_locked(&mut data, now).unwrap().is_empty());
}

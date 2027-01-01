#![allow(clippy::unwrap_used)]

use super::*;

#[test]
fn explicit_verification_is_not_implicit_completion() {
    let mut progress = Progress::new(false);
    let item = progress.add("checking.bin", 100).unwrap();
    let start = Instant::now();
    let now = start + Duration::from_secs(1);
    progress.update_at(item, 0, false, start).unwrap();
    progress.update_at(item, 100, false, now).unwrap();
    progress.status(item, Status::Verifying).unwrap();

    let row = progress.frame_at(now).unwrap().0.remove(0);
    assert!(row.contains("100.0%") && row.contains("Verifying"));
    assert!(!row.contains("Done") && !row.contains("ETA"));
    let totals = progress.totals().unwrap();
    assert_eq!(totals.completed, 100);
    assert_eq!(totals.finished, 0);
    assert_eq!(totals.status, Status::Verifying);

    let overall = progress.overall_at(now).unwrap();
    assert!(overall.contains("Verifying") && overall.contains("0/1 files"));
    assert!(!overall.contains("Done") && !overall.contains("ETA"));
    assert!(!overall.contains("B/s"));
    assert!(!progress.close_at(true, now).unwrap());
    assert_eq!(progress.snapshot(item).unwrap().status, Status::Canceled);
}

#[test]
fn verifying_leaf_does_not_contribute_transfer_speed_to_an_active_sibling() {
    let progress = Progress::new(false);
    let checking = progress.add("checking.bin", 100).unwrap();
    let active = progress.add("active.bin", 1000).unwrap();
    let start = Instant::now();
    let now = start + Duration::from_secs(1);
    for item in [checking, active] {
        progress.update_at(item, 0, false, start).unwrap();
    }
    progress.update_at(checking, 100, false, now).unwrap();
    progress.update_at(active, 200, false, now).unwrap();
    progress.status(checking, Status::Verifying).unwrap();

    let overview = progress.overall_at(now).unwrap();
    assert!(overview.contains("200.00 B/s | ETA 00:04"), "{overview}");
    assert!(overview.contains("0/2 files") && !overview.contains("300.00 B/s"));
    assert_eq!(progress.totals().unwrap().status, Status::Active);
}

#[test]
fn verification_outcomes_and_existing_completion_modes_stay_distinct() {
    for status in [Status::Complete, Status::Failed, Status::Canceled] {
        let mut progress = Progress::new(false);
        let item = progress.add("checking.bin", 100).unwrap();
        progress.update(item, 100, false).unwrap();
        progress.status(item, Status::Verifying).unwrap();
        progress.status(item, status).unwrap();
        let complete = status == Status::Complete;
        assert_eq!(progress.totals().unwrap().finished, usize::from(complete));
        assert_eq!(progress.close(true).unwrap(), complete);
        assert_eq!(progress.snapshot(item).unwrap().status, status);
    }

    // Command-owned upload finalization already defers completion.
    let mut progress = Progress::new(false);
    let item = progress.add("uploaded.bin", 100).unwrap();
    progress.defer_completion(item).unwrap();
    progress.update(item, 100, false).unwrap();
    progress.transferred(item).unwrap();
    assert_eq!(progress.snapshot(item).unwrap().status, Status::Verifying);
    assert_eq!(progress.totals().unwrap().finished, 0);
    assert!(!progress.frame().unwrap().0[0].contains("ETA"));
    progress.status(item, Status::Complete).unwrap();
    assert!(progress.close(true).unwrap());

    // Ordinary byte-complete rows with no verification still finish implicitly.
    let mut progress = Progress::new(false);
    let item = progress.add("ordinary.bin", 100).unwrap();
    progress.update(item, 100, false).unwrap();
    assert!(progress.frame().unwrap().0[0].contains("Done"));
    assert_eq!(progress.totals().unwrap().finished, 1);
    assert!(progress.close(true).unwrap());
    assert_eq!(progress.snapshot(item).unwrap().status, Status::Complete);
}

#[test]
fn aggregate_verification_does_not_override_queued_paused_or_failed_work() {
    let progress = Progress::new(false);
    let checking = progress.add("checking.bin", 100).unwrap();
    let queued = progress.add("queued.bin", 100).unwrap();
    let now = Instant::now();
    progress.update_at(checking, 100, true, now).unwrap();
    progress.status(checking, Status::Verifying).unwrap();
    assert_eq!(progress.totals().unwrap().status, Status::Active);
    assert!(progress.overall_at(now).unwrap().contains("ETA --:--"));

    progress.status(queued, Status::Skipped).unwrap();
    assert_eq!(progress.totals().unwrap().status, Status::Verifying);
    progress.pause(true).unwrap();
    let paused = progress.overall_at(now).unwrap();
    assert!(paused.contains("Paused") && !paused.contains("ETA"));
    progress.pause(false).unwrap();

    let failed = progress.add("failed.bin", 100).unwrap();
    progress.status(failed, Status::Failed).unwrap();
    assert_eq!(progress.totals().unwrap().status, Status::Failed);
    let overview = progress.overall_at(now).unwrap();
    assert!(overview.contains("Failed") && !overview.contains("ETA"));
}

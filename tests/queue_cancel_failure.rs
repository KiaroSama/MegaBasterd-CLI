// SPDX-License-Identifier: GPL-3.0-or-later
use std::{fs, path::PathBuf};

use megabasterd_cli::{
    cli::queue::{HeartbeatTiming, run},
    error::{Error, Result},
    storage::queue::{JobStatus, JobType, Queue, QueuePayload},
    transfers::control::Control,
};

fn fixture() -> Result<(private_tempfile::TempDir, Queue)> {
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(".ci-work/queue-cancel-tests");
    fs::create_dir_all(&base)?;
    let scratch = private_tempfile::Builder::new()
        .prefix("queue-cancel-")
        .tempdir_in(base)?;
    let queue = Queue::new(scratch.path().join("queue.json"));
    Ok((scratch, queue))
}

fn add(queue: &Queue) -> Result<String> {
    queue.add(
        JobType::Download,
        &QueuePayload {
            source: "synthetic source".into(),
            destination: "synthetic destination".into(),
            account: None,
            password: None,
            error: None,
        },
    )
}

#[test]
fn definite_failure_racing_cancel_is_terminal_and_requires_explicit_retry() -> Result<()> {
    let (_scratch, queue) = fixture()?;
    let first = add(&queue)?;
    let second = add(&queue)?;
    let control = Control::new();
    let mut calls = 0;
    let Err(error) = run(&queue, &control, HeartbeatTiming::default(), |item, _| {
        calls += 1;
        assert_eq!(item.id, first);
        control.cancel();
        Err(Error::invalid("controlled known failure"))
    }) else {
        panic!("canceled failing executor must return an error");
    };

    assert_eq!(calls, 1);
    assert!(matches!(error, Error::Invalid(ref message) if message == "controlled known failure"));
    let items = queue.list()?;
    assert_eq!(items[0].status, JobStatus::Failed);
    assert!(items[0].finished_iso.is_some());
    assert!(items[0].run_id.is_none());
    assert!(items[0].heartbeat_iso.is_none());
    assert_eq!(items[1].id, second);
    assert_eq!(items[1].status, JobStatus::Pending);
    assert_eq!(
        queue.payload(&items[0])?.error.as_deref(),
        Some("Invalid input: controlled known failure"),
    );

    let reopened = Queue::new(queue.path());
    assert!(reopened.recover_interrupted()?.is_empty());
    let Some(next) = reopened.claim_next("later-run")? else {
        panic!("pending sibling should be claimable");
    };
    assert_eq!(next.item.id, second);
    reopened.finish(&next.item, JobStatus::Done, None)?;
    drop(next);
    assert!(reopened.claim_next("later-run")?.is_none());

    assert!(reopened.retry(&first)?);
    let Some(next) = reopened.claim_next("explicit-retry")? else {
        panic!("explicitly retried failure should be claimable");
    };
    assert_eq!(next.item.id, first);
    Ok(())
}

#[test]
fn actual_cancel_stays_interrupted_but_panic_with_cancel_stays_unsettled() -> Result<()> {
    for panic_after_cancel in [false, true] {
        let (_scratch, queue) = fixture()?;
        let first = add(&queue)?;
        let second = add(&queue)?;
        let control = Control::new();
        let Err(error) = run(&queue, &control, HeartbeatTiming::default(), |item, _| {
            assert_eq!(item.id, first);
            control.cancel();
            if panic_after_cancel {
                panic!("controlled executor panic");
            }
            Err(Error::Canceled)
        }) else {
            panic!("canceled executor must return an error");
        };

        let items = queue.list()?;
        if panic_after_cancel {
            assert!(matches!(error, Error::Protocol(_)));
            assert_eq!(items[0].status, JobStatus::Active);
        } else {
            assert!(matches!(error, Error::Canceled));
            assert_eq!(items[0].status, JobStatus::Interrupted);
        }
        assert_eq!(items[1].id, second);
        assert_eq!(items[1].status, JobStatus::Pending);
    }
    Ok(())
}

#[path = "common/private_tempfile.rs"]
mod private_tempfile;

// SPDX-License-Identifier: GPL-3.0-or-later
use std::{fs, sync::Barrier, thread};

use megabasterd_cli::storage::queue::{JobStatus, JobType, Queue, QueuePayload};

#[path = "common/private_tempfile.rs"]
mod private_tempfile;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn payload(source: &str, destination: &str) -> QueuePayload {
    QueuePayload {
        source: source.into(),
        destination: destination.into(),
        account: None,
        password: None,
        error: None,
    }
}

#[test]
fn concurrent_watchers_admit_only_one_pending_source() -> TestResult {
    let fixture = private_tempfile::tempdir()?;
    let path = fixture.path().join("queue.json");
    let barrier = Barrier::new(2);
    let results = thread::scope(|scope| {
        let handles = ["first destination", "second destination"].map(|destination| {
            let path = &path;
            let barrier = &barrier;
            scope.spawn(move || {
                let queue = Queue::new(path);
                let payload = payload("synthetic-source", destination);
                barrier.wait();
                queue.add_watch(&payload)
            })
        });
        handles.map(|handle| {
            handle
                .join()
                .map_err(|_| std::io::Error::other("watch enqueue thread panicked"))
        })
    });
    let [first, second] = results;
    let (first, second) = (first??, second??);
    assert_ne!(first.is_some(), second.is_some());
    let queue = Queue::new(path);
    let items = queue.list()?;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].status, JobStatus::Pending);
    assert_eq!(items[0].kind, JobType::Download);
    assert_eq!(
        Some(items[0].id.as_str()),
        first.as_deref().or(second.as_deref())
    );
    assert_eq!(queue.payload(&items[0])?.source, "synthetic-source");
    Ok(())
}

#[test]
fn watch_guard_preserves_explicit_add_and_exact_pending_source_semantics() -> TestResult {
    let fixture = private_tempfile::tempdir()?;
    let queue = Queue::new(fixture.path().join("queue.json"));
    let original = payload("synthetic-source", "first destination");
    // Existing watch semantics consider all pending job kinds, and source only.
    queue.add(JobType::Upload, &original)?;
    let before = fs::read(queue.path())?;
    assert!(
        queue
            .add_watch(&payload("synthetic-source", "another destination"))?
            .is_none()
    );
    assert_eq!(fs::read(queue.path())?, before);
    let explicit = queue.add(JobType::Download, &original)?;
    assert_eq!(queue.list()?.len(), 2);
    let active = queue
        .claim_next("synthetic-run")?
        .ok_or("expected first pending item")?;
    queue.finish(&active.item, JobStatus::Done, None)?;
    drop(active);
    let active = queue
        .claim_next("synthetic-run")?
        .ok_or("expected second pending item")?;
    assert_eq!(active.item.id, explicit);
    queue.finish(&active.item, JobStatus::Done, None)?;
    drop(active);

    assert!(queue.add_watch(&original)?.is_some());
    assert!(
        queue
            .add_watch(&payload("Synthetic-source", "first destination"))?
            .is_some()
    );
    let items = queue.list()?;
    assert_eq!(items.len(), 4);
    assert_eq!(
        items
            .iter()
            .filter(|item| item.status == JobStatus::Pending)
            .count(),
        2
    );
    Ok(())
}

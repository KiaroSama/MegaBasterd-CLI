// SPDX-License-Identifier: GPL-3.0-or-later
//! Oversized diagnostics must not leave completed execution attempts active.
#![allow(clippy::unwrap_used)]

use megabasterd_cli::{
    cli::queue::{HeartbeatTiming, run},
    error::Error,
    storage::queue::{JobStatus, JobType, Queue, QueuePayload},
    transfers::control::Control,
};

const LIMIT: usize = 1024 * 1024;
const MARKER: &str = "[queue diagnostic omitted: size limit]";

fn fixture() -> (private_tempfile::TempDir, Queue) {
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".ci-work/queue-bounded");
    std::fs::create_dir_all(&base).unwrap();
    let scratch = private_tempfile::tempdir_in(base).unwrap();
    let queue = Queue::new(scratch.path().join("private/queue.json"));
    (scratch, queue)
}

fn payload() -> QueuePayload {
    QueuePayload {
        source: "fixture.bin".into(),
        destination: "example".into(),
        account: Some("fixture-account@example.invalid".into()),
        password: Some("秘密".into()),
        error: None,
    }
}

fn finish(queue: &Queue, payload: &QueuePayload, error: &str) -> QueuePayload {
    let id = queue.add(JobType::Upload, payload).unwrap();
    let claim = queue.claim_next("fixture-run").unwrap().unwrap();
    queue
        .finish(&claim.item, JobStatus::Failed, Some(error))
        .unwrap();
    drop(claim);
    let item = queue
        .list()
        .unwrap()
        .into_iter()
        .find(|v| v.id == id)
        .unwrap();
    assert_eq!(item.status, JobStatus::Failed);
    assert!(item.finished_iso.is_some());
    assert!(item.run_id.is_none());
    assert!(item.heartbeat_iso.is_none());
    let saved = queue.payload(&item).unwrap();
    assert_eq!(saved.source, payload.source);
    assert_eq!(saved.destination, payload.destination);
    assert_eq!(saved.account, payload.account);
    assert_eq!(saved.password, payload.password);
    saved
}

#[test]
fn redaction_precedes_size_check_and_short_messages_are_preserved() {
    let (_scratch, queue) = fixture();
    let p = payload();
    let short = finish(&queue, &p, "failure: 秘密 token=syntheticvalue");
    assert_eq!(
        short.error.as_deref(),
        Some("failure: <redacted> token=<redacted>")
    );
    // Pattern redaction can also shrink an initially oversized diagnostic.
    let shrinking = format!("token={}", "x".repeat(LIMIT / 4 + 1));
    let shrunk = finish(&queue, &p, &shrinking);
    assert_eq!(shrunk.error.as_deref(), Some("token=<redacted>"));
    let oversized = finish(&queue, &p, &"界".repeat(LIMIT / 4));
    assert_eq!(oversized.error.as_deref(), Some(MARKER));
    // The incoming diagnostic is under the field limit, but identity redaction expands it.
    let expanding = "秘密".repeat(40_000);
    assert!(expanding.len() < LIMIT / 4);
    let expanded = finish(&queue, &p, &expanding);
    assert_eq!(expanded.error.as_deref(), Some(MARKER));
}

#[test]
fn serialized_payload_budget_uses_marker_or_none_without_changing_other_fields() {
    let (_scratch, queue) = fixture();
    let mut p = payload();
    p.source = "\u{0001}".repeat((LIMIT - 512) / 6);
    p.destination.clear();
    let base = serde_json::to_vec(&p).unwrap().len();
    assert!(base < LIMIT - 64);
    // Quotes expand on serialization: the raw diagnostic fits the field bound.
    p.destination = "d".repeat(LIMIT - base - 64);
    assert_eq!(serde_json::to_vec(&p).unwrap().len(), LIMIT - 64);
    let escaped = finish(&queue, &p, &"\"".repeat(64));
    assert_eq!(escaped.error.as_deref(), Some(MARKER));

    // A valid original payload has no room even for the safe marker.
    p.destination.push_str(&"d".repeat(64));
    assert_eq!(serde_json::to_vec(&p).unwrap().len(), LIMIT);
    let full = finish(&queue, &p, "ordinary failure");
    assert_eq!(full.error, None);
}

#[test]
fn oversized_failure_is_terminal_and_runner_continues_to_sibling() {
    let (_scratch, queue) = fixture();
    let p = payload();
    queue.add(JobType::Upload, &p).unwrap();
    queue.add(JobType::Upload, &p).unwrap();
    let mut calls = 0;
    run(
        &queue,
        &Control::new(),
        HeartbeatTiming::default(),
        |_, _| {
            calls += 1;
            if calls == 1 {
                Err(Error::protocol("界".repeat(LIMIT / 4)))
            } else {
                Ok(())
            }
        },
    )
    .unwrap();
    assert_eq!(calls, 2);
    let rows = queue.list().unwrap();
    assert_eq!(rows[0].status, JobStatus::Failed);
    assert_eq!(rows[1].status, JobStatus::Done);
    assert_eq!(
        queue.payload(&rows[0]).unwrap().error.as_deref(),
        Some(MARKER)
    );
    assert!(queue.claim_next("fixture-next").unwrap().is_none());
}

#[path = "common/private_tempfile.rs"]
mod private_tempfile;

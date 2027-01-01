// SPDX-License-Identifier: GPL-3.0-or-later
//! Explicitly uncertain queue outcomes are not ordinary expired leases.
#![allow(clippy::unwrap_used)]

use std::{fs, path::Path};

use megabasterd_cli::{
    cli::queue::{HeartbeatTiming, run},
    error::Error,
    storage::{
        files::Store,
        queue::{JobStatus, JobType, Queue, QueuePayload},
    },
    transfers::control::Control,
};
use serde_json::{Value, json};

fn fixture() -> (private_tempfile::TempDir, Queue) {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join(".ci-work/queue-reconciliation");
    fs::create_dir_all(&base).unwrap();
    let scratch = private_tempfile::tempdir_in(base).unwrap();
    let queue = Queue::new(scratch.path().join("private/queue.json"));
    (scratch, queue)
}

fn payload() -> QueuePayload {
    QueuePayload {
        source: "synthetic.bin".into(),
        destination: String::new(),
        account: None,
        password: None,
        error: None,
    }
}

fn edit_item(queue: &Queue, edit: impl FnOnce(&mut Value)) {
    let locked = Store::new(queue.path()).lock().unwrap();
    let mut data: Value = locked.load().unwrap().unwrap();
    edit(&mut data["items"][0]);
    locked.save(&data).unwrap();
}

fn expire(queue: &Queue) {
    edit_item(queue, |item| {
        item["heartbeat_iso"] = json!("2000-01-01T00:00:00Z");
    });
}

fn stored(queue: &Queue) -> Value {
    serde_json::from_slice(&fs::read(queue.path()).unwrap()).unwrap()
}

#[test]
fn explicit_ambiguity_stays_active_after_expiry_while_pending_sibling_can_run() {
    let (_scratch, queue) = fixture();
    let uncertain = queue.add(JobType::Upload, &payload()).unwrap();
    let sibling = queue.add(JobType::Upload, &payload()).unwrap();
    assert!(
        stored(&queue)["data"]["items"][0]
            .get("reconciliation_required")
            .is_none()
    );
    let mut calls = Vec::new();
    let result = run(
        &queue,
        &Control::new(),
        HeartbeatTiming::default(),
        |item, _| {
            calls.push(item.id.clone());
            Err(Error::AmbiguousMutation("synthetic"))
        },
    );
    assert!(matches!(result, Err(Error::AmbiguousMutation("synthetic"))));
    assert_eq!(calls, [uncertain.clone()]);

    expire(&queue);
    let before = fs::read(queue.path()).unwrap();
    let restarted = Queue::new(queue.path());
    assert!(restarted.recover_interrupted().unwrap().is_empty());
    assert!(!restarted.retry(&uncertain).unwrap());
    assert_eq!(restarted.retry_all().unwrap(), 0);
    assert_eq!(fs::read(queue.path()).unwrap(), before);
    assert_eq!(
        stored(&queue)["data"]["items"][0]["reconciliation_required"],
        true
    );

    let mut later = Vec::new();
    let summary = run(
        &restarted,
        &Control::new(),
        HeartbeatTiming::default(),
        |item, _| {
            later.push(item.id.clone());
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(later, [sibling]);
    assert_eq!(
        (summary.succeeded, summary.failed, summary.recovered),
        (1, 0, 0)
    );
    let items = restarted.list().unwrap();
    assert_eq!(items[0].id, uncertain);
    assert_eq!(items[0].status, JobStatus::Active);
    assert_eq!(items[0].lease_epoch, 1);
    assert_eq!(items[1].status, JobStatus::Done);
    assert!(restarted.claim_next("no-replay").unwrap().is_none());

    // Preserve existing explicit removal semantics for an unlocked row.
    assert!(restarted.remove(&uncertain).unwrap());
    assert_eq!(restarted.list().unwrap().len(), 1);
}

#[test]
fn legacy_unmarked_expired_crash_recovers_only_after_owner_releases() {
    let (_scratch, queue) = fixture();
    let id = queue.add(JobType::Upload, &payload()).unwrap();
    let claim = queue.claim_next("ordinary-crash").unwrap().unwrap();
    expire(&queue);
    assert!(
        stored(&queue)["data"]["items"][0]
            .get("reconciliation_required")
            .is_none()
    );
    let restarted = Queue::new(queue.path());
    let before = fs::read(queue.path()).unwrap();
    assert!(restarted.recover_interrupted().unwrap().is_empty());
    assert!(restarted.claim_next("held-owner").unwrap().is_none());
    assert_eq!(fs::read(queue.path()).unwrap(), before);
    drop(claim);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    loop {
        let recovered = restarted.recover_interrupted().unwrap();
        if !recovered.is_empty() || std::time::Instant::now() >= deadline {
            assert_eq!(recovered, [id.clone()]);
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let new = restarted.claim_next("resumed").unwrap().unwrap();
    assert_eq!(new.item.id, id);
    assert_eq!(new.item.lease_epoch, 2);
    restarted.finish(&new.item, JobStatus::Done, None).unwrap();
    assert_eq!(restarted.list().unwrap()[0].status, JobStatus::Done);
    assert!(
        stored(&queue)["data"]["items"][0]
            .get("reconciliation_required")
            .is_none()
    );
}

#[test]
fn inconsistent_marked_queue_documents_stay_unusable_and_preserve_original() {
    for variant in ["pending", "ownerless", "wrong-type"] {
        let (_scratch, queue) = fixture();
        queue.add(JobType::Upload, &payload()).unwrap();
        if variant == "ownerless" {
            let claim = queue.claim_next("owner").unwrap().unwrap();
            drop(claim);
        }
        edit_item(&queue, |item| {
            item["reconciliation_required"] = if variant == "wrong-type" {
                json!("true")
            } else {
                json!(true)
            };
            if variant == "ownerless" {
                item["run_id"] = Value::Null;
                item["heartbeat_iso"] = Value::Null;
            }
        });
        let before = fs::read(queue.path()).unwrap();
        assert!(matches!(queue.list(), Err(Error::Corrupt(_))));
        assert_eq!(fs::read(queue.path()).unwrap(), before);
    }
}

#[test]
fn marker_write_refuses_changed_generation_and_preserves_ambiguous_diagnostic() {
    let (_scratch, queue) = fixture();
    queue.add(JobType::Upload, &payload()).unwrap();
    let result = run(
        &queue,
        &Control::new(),
        HeartbeatTiming::default(),
        |_, _| {
            edit_item(&queue, |item| {
                item["lease_epoch"] = json!(2);
            });
            Err(Error::AmbiguousMutation("synthetic"))
        },
    );
    assert!(matches!(
        result,
        Err(Error::AmbiguousMutation(message)) if message.contains("reconciliation marker could not be saved")
    ));
    let item = &queue.list().unwrap()[0];
    assert_eq!(item.status, JobStatus::Active);
    assert_eq!(item.lease_epoch, 2);
    assert!(
        stored(&queue)["data"]["items"][0]
            .get("reconciliation_required")
            .is_none()
    );
}

#[path = "common/private_tempfile.rs"]
mod private_tempfile;

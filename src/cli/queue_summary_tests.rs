// SPDX-License-Identifier: GPL-3.0-or-later
//! Run summaries distinguish work performed from the state of saved queue records.
#![allow(clippy::unwrap_used)]

use std::{fs, path::Path};

use clap::Parser;

use super::*;
use crate::{
    cli::{
        args::{Cli, Command},
        auto_account_peer_tests::Capture,
    },
    terminal::output::Output,
};

#[test]
fn queue_run_with_no_execution_reports_no_execution_not_empty_queue() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join(".ci-work/queue-summary");
    fs::create_dir_all(&base).unwrap();
    for state in ["held", "terminal", "empty", "pending"] {
        let scratch = crate::test_support::tempdir_in(&base).unwrap();
        let mut context = Context::test_context(scratch.path());
        let stdout = Capture::default();
        let stderr = Capture::default();
        context.output = Output::with_writers(false, false, stdout.clone(), stderr.clone());
        let queue = Queue::new(context.paths.queue());
        if state != "empty" {
            queue
                .add(
                    JobType::Download,
                    &QueuePayload {
                        source: "synthetic-source".into(),
                        destination: String::new(),
                        account: None,
                        password: None,
                        error: None,
                    },
                )
                .unwrap();
        }
        let held = if matches!(state, "held" | "terminal") {
            let claim = queue.claim_next("synthetic-owner").unwrap().unwrap();
            if state == "terminal" {
                queue.finish(&claim.item, JobStatus::Done, None).unwrap();
                None
            } else {
                Some(claim)
            }
        } else {
            None
        };
        let before = if state == "empty" {
            None
        } else {
            Some(fs::read(queue.path()).unwrap())
        };
        let Some(Command::Queue(command)) = Cli::try_parse_from(["mb", "queue", "run"])
            .unwrap()
            .command
        else {
            panic!("queue run did not parse");
        };
        let mut executed = 0;
        handle_with(
            &mut context,
            command,
            &queue,
            HeartbeatTiming::default(),
            |_, _, _, _| {
                executed += 1;
                Ok(())
            },
        )
        .unwrap();
        let diagnostic = String::from_utf8(stderr.0.lock().unwrap().clone()).unwrap();
        assert!(stdout.0.lock().unwrap().is_empty());
        assert!(
            !diagnostic.contains("Queue is empty."),
            "{state}: {diagnostic}"
        );
        if state == "pending" {
            assert_eq!(executed, 1);
            assert!(diagnostic.contains("[OK] 1 queue job(s) completed."));
            assert_eq!(queue.list().unwrap()[0].status, JobStatus::Done);
        } else {
            assert_eq!(executed, 0, "{state}");
            assert!(
                diagnostic.contains("[OK] No queue jobs were executed."),
                "{state}"
            );
            let items = queue.list().unwrap();
            match state {
                "held" => {
                    let claim = held.as_ref().unwrap();
                    assert_eq!(items.len(), 1);
                    assert_eq!(items[0].status, JobStatus::Active);
                    assert_eq!(items[0].id, claim.item.id);
                    assert_eq!(items[0].run_id, claim.item.run_id);
                    assert_eq!(items[0].lease_epoch, claim.item.lease_epoch);
                }
                "terminal" => {
                    assert_eq!(items.len(), 1);
                    assert_eq!(items[0].status, JobStatus::Done);
                }
                "empty" => assert!(items.is_empty()),
                _ => unreachable!(),
            }
            if let Some(before) = before {
                assert_eq!(fs::read(queue.path()).unwrap(), before, "{state}");
            }
        }
        drop(held);
        if state == "empty" {
            handle_with(
                &mut context,
                args::Queue::List,
                &queue,
                HeartbeatTiming::default(),
                |_, _, _, _| panic!("list must not execute jobs"),
            )
            .unwrap();
            let diagnostic = String::from_utf8(stderr.0.lock().unwrap().clone()).unwrap();
            assert!(diagnostic.contains("[INFO] Queue is empty."));
        }
    }
}

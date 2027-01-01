// SPDX-License-Identifier: GPL-3.0-or-later
#![allow(clippy::unwrap_used)]

use std::{fs, path::Path};

use super::*;
use crate::{cli::auto_account_peer_tests::Capture, terminal::output::Output};

#[test]
fn queue_list_distinguishes_known_uncertainty_without_changing_other_rows() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join(".ci-work/queue-reconciliation-list");
    fs::create_dir_all(&base).unwrap();
    let scratch = crate::test_support::tempdir_in(base).unwrap();
    let mut context = Context::test_context(scratch.path());
    let stdout = Capture::default();
    context.output = Output::with_writers(false, false, stdout.clone(), Vec::new());
    let queue = Queue::new(context.paths.queue());
    let payload = QueuePayload {
        source: "synthetic.bin".into(),
        destination: String::new(),
        account: None,
        password: None,
        error: None,
    };
    let first = queue.add(JobType::Upload, &payload).unwrap();
    let second = queue.add(JobType::Upload, &payload).unwrap();
    assert!(matches!(
        run(&queue, &Control::new(), HeartbeatTiming::default(), |_, _| {
            Err(Error::AmbiguousMutation("synthetic"))
        }),
        Err(Error::AmbiguousMutation("synthetic"))
    ));
    handle_with(
        &mut context,
        args::Queue::List,
        &queue,
        HeartbeatTiming::default(),
        |_, _, _, _| panic!("Queue list must not execute transfers"),
    )
    .unwrap();
    let output = String::from_utf8(stdout.0.lock().unwrap().clone()).unwrap();
    let lines: Vec<_> = output.lines().collect();
    assert_eq!(lines[0], "ID | Type | Source | Destination | Size | Status");
    assert!(lines[1].starts_with(&first));
    assert!(lines[1].ends_with(" | active (reconciliation required)"));
    assert!(lines[2].starts_with(&second));
    assert!(lines[2].ends_with(" | pending"));
    assert_eq!(lines.len(), 3);
}

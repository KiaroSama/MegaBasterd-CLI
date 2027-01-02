// SPDX-License-Identifier: GPL-3.0-or-later
//! Queue size is an observed admission-time display snapshot, not an execution constraint.

use super::*;
use crate::{
    cli::args::{Cli, Command},
    terminal::output::Output,
};
use clap::Parser;
use std::{
    ffi::OsString,
    fs,
    io::{self, Write},
    path::Path,
    sync::Mutex,
};

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .map_err(|_| io::Error::other("Queue fixture output lock poisoned"))?
            .write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn command(context: &mut Context, arguments: &[OsString]) -> Result<()> {
    let cli = Cli::try_parse_from(
        [OsString::from("mb"), OsString::from("queue")]
            .into_iter()
            .chain(arguments.iter().cloned()),
    )
    .map_err(|error| Error::invalid(error.to_string()))?;
    let Some(Command::Queue(command)) = cli.command else {
        return Err(Error::invalid("Queue fixture command did not parse"));
    };
    handle(context, command, |_, _, _, _| {
        Err(Error::invalid(
            "Offline queue display fixture must not execute transfers",
        ))
    })
}

#[test]
fn queued_upload_size_is_admission_snapshot_and_survives_reopen_and_retry() -> Result<()> {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join(".ci-work/queue-size");
    fs::create_dir_all(&base)?;
    let scratch = crate::test_support::tempdir_in(base)?;
    let mut context = Context::test_context(scratch.path());
    let queue = Queue::new(context.paths.queue());
    let full = scratch.path().join("synthetic 17 bytes.txt");
    let empty = scratch.path().join("empty.txt");
    fs::write(&full, [b'a'; 17])?;
    fs::write(&empty, [])?;

    // Existing library entries keep the historical unknown-size default.
    let old = queue.add(
        JobType::Upload,
        &QueuePayload {
            source: "legacy-upload".into(),
            destination: String::new(),
            account: None,
            password: None,
            error: None,
        },
    )?;
    let old_bytes = serde_json::to_vec(&queue.list()?[0])?;

    for file in [&full, &empty] {
        command(
            &mut context,
            &["add-upload".into(), file.as_os_str().to_owned()],
        )?;
    }
    command(
        &mut context,
        &["add-download".into(), "synthetic-download".into()],
    )?;

    let reopened = Queue::new(queue.path());
    let entries = reopened.list()?;
    assert_eq!(entries.len(), 4);
    assert_eq!(serde_json::to_vec(&entries[0])?, old_bytes);
    assert_eq!(entries[1].kind, JobType::Upload);
    assert_eq!(entries[1].size, 17);
    assert_eq!(entries[2].kind, JobType::Upload);
    assert_eq!(entries[2].size, 0);
    assert_eq!(entries[3].kind, JobType::Download);
    assert_eq!(entries[3].size, 0);

    // List output uses the exact observed value, and does not re-stat the upload.
    fs::write(&full, [b'b'; 29])?;
    let capture = Capture::default();
    context.output = Output::with_writers(false, true, capture.clone(), Vec::new());
    command(&mut context, &["list".into()])?;
    let stdout = capture
        .0
        .lock()
        .map_err(|_| io::Error::other("Queue fixture output lock poisoned"))?;
    let stdout = String::from_utf8_lossy(&stdout);
    let lines: Vec<_> = stdout.lines().collect();
    assert_eq!(lines.len(), 5);
    assert!(lines[0].contains("Size"));
    for (index, size) in [(1, 0), (2, 17), (3, 0), (4, 0)] {
        let fields: Vec<_> = lines[index].split(" | ").collect();
        assert_eq!(fields[0], entries[index - 1].id);
        assert_eq!(fields[4], size.to_string());
        assert_eq!(fields[5], "pending");
    }

    // Only a controlled state transition; no actual transfer is invoked.
    assert!(reopened.remove(&old)?);
    let upload = &entries[1].id;
    let claim = reopened
        .claim_next("size-regression")?
        .ok_or_else(|| Error::invalid("Expected pending upload claim"))?;
    assert_eq!(&claim.item.id, upload);
    reopened.finish(&claim.item, JobStatus::Failed, Some("synthetic test"))?;
    drop(claim);
    assert!(reopened.retry(upload)?);
    let after = Queue::new(queue.path()).list()?;
    assert_eq!(after[0].id, *upload);
    assert_eq!(after[0].size, 17);
    assert_eq!(after[0].status, JobStatus::Pending);
    assert_eq!(after[1].size, 0);
    assert_eq!(after[2].size, 0);
    Ok(())
}

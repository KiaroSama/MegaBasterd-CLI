use std::path::PathBuf;
use std::time::Duration;
#[cfg(any(not(windows), test))]
use std::{ffi::OsString, path::Path};

use super::{args, context::Context};
use crate::error::{Error, Result};
#[cfg(any(not(windows), test))]
use crate::platform::process;
use crate::protocol::links;
use crate::storage::queue::{JobStatus, JobType, Queue, QueuePayload};

#[cfg(test)]
#[path = "watch_tests.rs"]
mod tests;

#[cfg(test)]
const TEST_CLIPBOARD: &[(&str, &[&str])] =
    &[("preferred-clipboard", &[]), ("fallback-clipboard", &[])];
#[cfg(any(target_os = "linux", test))]
const LINUX_CLIPBOARD: &[(&str, &[&str])] = &[
    ("wl-paste", &["-n"]),
    ("xclip", &["-selection", "clipboard", "-o"]),
];

#[cfg(windows)]
fn clipboard(context: &Context) -> Result<String> {
    crate::platform::clipboard::read(&context.control)
}

#[cfg(not(windows))]
fn clipboard(context: &Context) -> Result<String> {
    #[cfg(target_os = "linux")]
    let commands = LINUX_CLIPBOARD;
    clipboard_with(commands, |program, args| {
        process::run(
            program,
            args,
            Duration::from_secs(5),
            1024 * 1024,
            64 * 1024,
            &context.control,
        )
    })
}

#[cfg(any(not(windows), test))]
fn clipboard_with(
    commands: &[(&str, &[&str])],
    mut run: impl FnMut(&Path, &[OsString]) -> Result<process::ProcessOutput>,
) -> Result<String> {
    for &(program, args) in commands {
        let args: Vec<_> = args.iter().map(|arg| OsString::from(*arg)).collect();
        match run(Path::new(program), &args) {
            Ok(output) if output.status.success() => {
                return String::from_utf8(output.stdout)
                    .map_err(|_| Error::protocol("Clipboard backend returned non-UTF-8 text"));
            }
            Err(Error::Canceled) => return Err(Error::Canceled),
            _ => (),
        }
    }
    Err(Error::MissingTool(
        "No usable clipboard backend; install/configure the platform clipboard utility yourself"
            .into(),
    ))
}

pub fn dispatch(
    context: &mut Context,
    interval: f64,
    output: Option<PathBuf>,
    run: bool,
    auth: args::VaultOptions,
) -> Result<()> {
    if !interval.is_finite() || !(0.05..=3600.0).contains(&interval) {
        return Err(Error::invalid(
            "Clipboard interval must be between 0.05 and 3600 seconds",
        ));
    }
    let delay = Duration::try_from_secs_f64(interval)
        .map_err(|_| Error::invalid("Clipboard interval exceeds its supported duration"))?;
    let queue = Queue::new(context.paths.queue());
    let destination = output
        .map(|value| value.to_string_lossy().into_owned())
        .unwrap_or_else(|| context.config.download_path.clone());
    drive(
        context,
        &queue,
        &WatchOptions {
            destination,
            run,
            auth,
        },
        clipboard,
        |context| context.control.wait(delay),
        |queue, payload| queue.add(JobType::Download, payload),
    )
}

struct WatchOptions {
    destination: String,
    run: bool,
    auth: args::VaultOptions,
}

fn drive(
    context: &mut Context,
    queue: &Queue,
    options: &WatchOptions,
    mut read: impl FnMut(&Context) -> Result<String>,
    mut wait: impl FnMut(&Context) -> Result<()>,
    mut add: impl FnMut(&Queue, &QueuePayload) -> Result<String>,
) -> Result<()> {
    // Refuse pre-existing corruption before starting a clipboard backend.
    queue.list()?;
    let mut previous = read(context)?;
    context
        .output
        .message("INFO", "Watching clipboard for MEGA links; Ctrl+C to stop.")?;
    loop {
        match wait(context) {
            Err(Error::Canceled) => break,
            result => result?,
        }
        let current = match read(context) {
            Err(Error::Canceled) => break,
            result => result?,
        };
        if current == previous {
            continue;
        }
        previous = current.clone();
        for value in current
            .lines()
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            if !links::is_mega_url(value) {
                continue;
            }
            let items = match queue.list() {
                Ok(items) => items,
                Err(Error::Busy(_)) => {
                    context
                        .output
                        .message("WARNING", "Queue is busy; copy the link again to retry.")?;
                    continue;
                }
                Err(error) => return Err(error),
            };
            let mut duplicate = false;
            for item in items
                .iter()
                .filter(|item| item.status == JobStatus::Pending)
            {
                if queue.payload(item)?.source == value {
                    duplicate = true;
                    break;
                }
            }
            if duplicate {
                continue;
            }
            let payload = QueuePayload {
                source: value.into(),
                destination: options.destination.clone(),
                account: None,
                password: None,
                error: None,
            };
            match add(queue, &payload) {
                Ok(id) => context.output.message(
                    "SUCCESS",
                    &format!("Queued {} as {id}", crate::terminal::redaction::text(value)),
                )?,
                Err(Error::Busy(_)) => {
                    context
                        .output
                        .message("WARNING", "Queue is busy; copy the link again to retry.")?;
                    continue;
                }
                Err(error) => return Err(error),
            }
            if options.run {
                if options.auth.vault_passphrase.is_none()
                    && std::env::var_os("MEGABASTERD_VAULT_PASSPHRASE").is_none()
                    && queue.list()?.iter().any(|item| {
                        item.kind == JobType::Upload && item.status == JobStatus::Pending
                    })
                {
                    context.output.message(
                        "WARNING",
                        "Queue was not run: pending uploads need a vault passphrase.",
                    )?;
                    continue;
                }
                super::queue::handle(
                    context,
                    args::Queue::Run {
                        auth: options.auth.clone(),
                    },
                    super::queue_transfer::execute,
                )?;
            }
        }
    }
    context.output.message("INFO", "Watch stopped.")
}

#[cfg(test)]
mod retry_after_empty_tests {
    use super::*;
    use crate::terminal::output::Output;
    use std::{
        cell::Cell,
        io::{self, Write},
        sync::{Arc, Mutex},
    };

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let mut output = self
                .0
                .lock()
                .map_err(|_| io::Error::other("Watch fixture output lock poisoned"))?;
            if bytes.len() > 8192usize.saturating_sub(output.len()) {
                return Err(io::Error::other("Watch fixture output exceeded its bound"));
            }
            output.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn cleared_clipboard_allows_busy_link_retry_but_pending_item_stays_unique() -> Result<()> {
        const LINK: &str = "https://mega.nz/file/x#y";
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join(".ci-work/watch");
        std::fs::create_dir_all(&base)?;
        let scratch = crate::test_support::tempdir_in(base)?;
        let mut context = Context::test_context(scratch.path());
        let stdout = Capture::default();
        let stderr = Capture::default();
        context.output = Output::with_writers(false, false, stdout.clone(), stderr.clone());
        let queue = Queue::new(context.paths.queue());
        let options = WatchOptions {
            destination: "output".into(),
            run: false,
            auth: args::VaultOptions {
                vault_passphrase: None,
                mfa_code: None,
            },
        };

        // Startup contents and unchanged samples never enqueue automatically.
        let mut startup = [LINK, LINK].into_iter();
        let startup_calls = Cell::new(0);
        drive(
            &mut context,
            &queue,
            &options,
            |_| startup.next().map(str::to_owned).ok_or(Error::Canceled),
            |_| Ok(()),
            |queue, payload| {
                startup_calls.set(startup_calls.get() + 1);
                queue.add(JobType::Download, payload)
            },
        )?;
        assert_eq!(startup_calls.get(), 0);
        assert!(queue.list()?.is_empty());

        let attempts = Cell::new(0);
        let mut reads = [
            ("", 0),
            (LINK, 0),
            (LINK, 1),
            ("", 1),
            (LINK, 1),
            ("", 2),
            (LINK, 2),
            (LINK, 2),
        ]
        .into_iter();
        drive(
            &mut context,
            &queue,
            &options,
            |_| {
                let (text, expected) = reads.next().ok_or(Error::Canceled)?;
                assert_eq!(attempts.get(), expected);
                Ok(text.to_owned())
            },
            |_| Ok(()),
            |queue, payload| {
                assert_eq!(payload.source, LINK);
                attempts.set(attempts.get() + 1);
                if attempts.get() == 1 {
                    Err(Error::Busy("synthetic contention".into()))
                } else {
                    queue.add(JobType::Download, payload)
                }
            },
        )?;
        assert_eq!(attempts.get(), 2);
        let items = queue.list()?;
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].status, JobStatus::Pending);
        assert_eq!(queue.payload(&items[0])?.source, LINK);
        assert!(stdout.0.lock().map_err(crate::error::poisoned)?.is_empty());
        let text =
            String::from_utf8_lossy(&stderr.0.lock().map_err(crate::error::poisoned)?).into_owned();
        assert_eq!(
            text.matches("Queue is busy; copy the link again to retry.").count(),
            1
        );
        assert_eq!(text.matches("Queued ").count(), 1);
        assert_eq!(text.matches("Watch stopped.").count(), 2);
        assert!(text.contains("#<key>"));
        assert!(!text.contains("#y"));
        Ok(())
    }
}

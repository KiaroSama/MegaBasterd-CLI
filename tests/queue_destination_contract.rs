// SPDX-License-Identifier: GPL-3.0-or-later
//! Actual CLI enqueue in one directory, followed by inspection from another.
#[path = "common/private_tempfile.rs"]
mod private_tempfile;

use std::{fs, path::Path, process::Command, time::Duration};

use megabasterd_cli::{
    error::Result,
    platform::process,
    storage::queue::{JobType, Queue, QueuePayload},
    transfers::control::Control,
};

fn invoke(root: &Path, cwd: &Path, args: &[&str]) -> Result<()> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_mb"));
    command.current_dir(cwd).env_clear();
    for key in [
        "LLVM_PROFILE_FILE",
        "PATH",
        "SystemRoot",
        "WINDIR",
        "PATHEXT",
        "LD_LIBRARY_PATH",
        "DYLD_LIBRARY_PATH",
    ] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    for key in [
        "HOME",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "TMP",
        "TEMP",
        "TMPDIR",
    ] {
        command.env(key, root);
    }
    command
        .env("MEGABASTERD_PROJECT_ROOT", root)
        .env("MEGABASTERD_USER_DIR", root.join("user"))
        .env("MEGABASTERD_LOG_DIR", root.join("logs"))
        .arg("--no-log-file")
        .args(args);
    let result = process::run_command(
        command,
        Duration::from_secs(10),
        64 * 1024,
        64 * 1024,
        &Control::new(),
        None,
    )?;
    assert!(
        result.status.success(),
        "CLI fixture failed: {:?} {}",
        result.status.code(),
        String::from_utf8_lossy(&result.stderr)
    );
    Ok(())
}

#[test]
fn queued_download_destination_survives_a_different_working_directory() -> Result<()> {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join(".ci-work/queue-destination");
    fs::create_dir_all(&base)?;
    let scratch = private_tempfile::tempdir_in(base)?;
    let root = scratch.path();
    let enqueue = root.join("enqueue cwd");
    let restart = root.join("restart cwd");
    fs::create_dir_all(&enqueue)?;
    fs::create_dir_all(&restart)?;
    let explicit = root.join("absolute output");
    let explicit_text = explicit.to_str().ok_or_else(|| {
        megabasterd_cli::error::Error::invalid("Fixture path must be UTF-8")
    })?;
    for (source, destination) in [
        ("https://mega.nz/file/relative#SYNTHETIC", Some("chapter files/episode")),
        ("https://mega.nz/file/absolute#SYNTHETIC", Some(explicit_text)),
        ("https://mega.nz/file/default#SYNTHETIC", None),
    ] {
        let mut args = vec!["queue", "add-download", source];
        if let Some(destination) = destination {
            args.extend(["--output", destination]);
        }
        invoke(root, &enqueue, &args)?;
    }
    let queue = Queue::new(root.join("user/native-v2/Data/queue.json"));
    let legacy = queue.add(
        JobType::Download,
        &QueuePayload {
            source: "https://mega.nz/file/legacy#SYNTHETIC".into(),
            destination: "legacy relative".into(),
            account: None,
            password: None,
            error: None,
        },
    )?;
    let before = fs::read(queue.path())?;
    invoke(root, &restart, &["queue", "list"])?;
    assert_eq!(fs::read(queue.path())?, before);
    let reopened = Queue::new(queue.path());
    let items = reopened.list()?;
    assert_eq!(items.len(), 4);
    let payloads = items
        .iter()
        .map(|item| reopened.payload(item))
        .collect::<Result<Vec<_>>>()?;
    let saved = Path::new(&payloads[0].destination);
    assert!(saved.is_absolute());
    assert_eq!(
        saved,
        std::path::absolute(enqueue.join("chapter files/episode"))?
    );
    assert_eq!(restart.join(saved).as_path(), saved);
    assert_eq!(
        Path::new(&payloads[1].destination),
        std::path::absolute(&explicit)?
    );
    assert!(payloads[2].destination.is_empty());
    assert_eq!(items[3].id, legacy);
    assert_eq!(payloads[3].destination, "legacy relative");
    assert!(!enqueue.join("chapter files").exists());
    assert!(!restart.join("chapter files").exists());
    assert!(!explicit.exists());
    Ok(())
}

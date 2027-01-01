// SPDX-License-Identifier: GPL-3.0-or-later
//! Native CLI admission stores explicit destinations for later process execution.
#![allow(clippy::unwrap_used)]

use std::{fs, path::Path, process::Command, time::Duration};

use megabasterd_cli::{
    platform::process,
    storage::{paths::Paths, queue::Queue},
    transfers::control::Control,
};

fn run(paths: &Paths, cwd: &Path, temporary: &Path, arguments: &[&str]) {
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
        command.env(key, temporary);
    }
    command
        .env("MEGABASTERD_PROJECT_ROOT", &paths.root)
        .env("MEGABASTERD_USER_DIR", paths.user.parent().unwrap())
        .env("MEGABASTERD_LOG_DIR", &paths.logs)
        .env("HOOKMAKER_MAX_TEST_WORKERS", "1")
        .arg("queue")
        .args(arguments);
    let output = process::run_command(
        command,
        Duration::from_secs(5),
        16 * 1024,
        16 * 1024,
        &Control::new(),
        None,
    )
    .unwrap();
    assert!(output.status.success());
}

#[test]
fn relative_output_is_bound_at_enqueue_and_list_does_not_change_it() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join(".ci-work/queue-destination-cli");
    fs::create_dir_all(&base).unwrap();
    let scratch = private_tempfile::tempdir_in(base).unwrap();
    let root = scratch.path().join("runtime");
    let paths = Paths {
        user: root.join("User/native-v2"),
        logs: root.join("Logs"),
        output: root.join("Output"),
        root,
    };
    let cwd = scratch.path().join("enqueue cwd");
    let later = scratch.path().join("later cwd");
    let temporary = scratch.path().join("temporary");
    for directory in [&cwd, &later, &temporary] {
        fs::create_dir(directory).unwrap();
    }
    let absolute = scratch.path().join("absolute");
    let relative = cwd.join("downloads");
    for (url, args) in [
        ("relative", vec!["-o", "downloads"]),
        ("absolute", vec!["-o", absolute.to_str().unwrap()]),
        ("default", Vec::new()),
    ] {
        let mut command = vec!["add-download", url];
        command.extend(args);
        run(&paths, &cwd, &temporary, &command);
    }
    // No actual transfer is run; the second invocation only reads the queue.
    run(&paths, &later, &temporary, &["list"]);
    let queue = Queue::new(paths.queue());
    let items = queue.list().unwrap();
    assert_eq!(items.len(), 3);
    for item in &items {
        let payload = queue.payload(item).unwrap();
        let expected = match payload.source.as_str() {
            "relative" => relative.to_str().unwrap(),
            "absolute" => absolute.to_str().unwrap(),
            "default" => "",
            _ => panic!("unexpected synthetic queue payload"),
        };
        assert_eq!(payload.destination, expected);
    }
    for directory in [&relative, &absolute, &paths.output, &later.join("downloads")] {
        assert!(!directory.exists());
    }
}

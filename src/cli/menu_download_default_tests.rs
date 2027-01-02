use std::{collections::VecDeque, ffi::OsString, fs, path::Path, time::Duration};

use clap::Parser;
use zeroize::Zeroizing;

use super::run_in_context;
use crate::{
    cli::{args::Cli, auto_account_peer_tests::Capture, context::Context},
    error::{Error, Result},
    storage::files::Store,
    terminal::output::Output,
};

fn cli() -> Result<Cli> {
    Cli::try_parse_from(["mb"]).map_err(|error| Error::invalid(error.to_string()))
}

fn download_answers(answers: &mut VecDeque<String>, directory: &str) {
    answers.extend(
        [
            "1",
            "https://mega.nz/file/ID#KEY",
            directory,
            "",
            "",
            "",
            "",
            "",
            "",
            "",
        ]
        .map(str::to_owned),
    );
}

#[test]
fn current_folder_defaults_follow_saved_changes_in_one_menu_session() -> Result<()> {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join(".ci-work/menu-folder-default");
    fs::create_dir_all(&base)?;
    let scratch = crate::test_support::tempdir_in(base)?;
    let mut context = Context::test_context(scratch.path());
    let stdout = Capture::default();
    let stderr = Capture::default();
    context.output = Output::with_writers(false, false, stdout, stderr);
    let initial = scratch.path().join("saved folder");
    let initial_text = initial.to_string_lossy().into_owned();
    let relative = "relative folder";
    let explicit = "explicit folder";
    context.config_store.set("download_path", &initial_text)?;

    let mut answers = VecDeque::new();
    download_answers(&mut answers, "");
    download_answers(&mut answers, explicit);
    // Blank keeps the saved option. Next select a new relative default.
    answers.extend(["7", "2", "", "2", relative, "0"].map(str::to_owned));
    download_answers(&mut answers, "");
    // Unset via Advanced; the next wizard defaults to application Output.
    answers.extend(["8", "config unset download_path"].map(str::to_owned));
    download_answers(&mut answers, "");
    // Set and reset in the Settings group; next wizard also uses Output.
    answers.extend(["7", "2", relative, "12", "0"].map(str::to_owned));
    download_answers(&mut answers, "");
    // Non-folder wizard does not need a new download path.
    answers.extend(["2", "https://mega.nz/file/ID#KEY", "", "exit"].map(str::to_owned));

    let mut prompts = Vec::new();
    let mut calls = Vec::new();
    run_in_context(
        &context,
        &cli()?,
        |prompt, _| {
            prompts.push(prompt.to_owned());
            Ok(answers.pop_front().map(Zeroizing::new))
        },
        |arguments| {
            let words: Vec<_> = arguments
                .iter()
                .map(|word| word.to_string_lossy().into_owned())
                .collect();
            let values: Vec<_> = words.iter().map(String::as_str).collect();
            let result = match values.as_slice() {
                ["mb", "config", "set", key, value] => context.config_store.set(key, value),
                ["mb", "config", "unset", key] => context.config_store.unset(key),
                ["mb", "config", "reset"] => context.config_store.reset(),
                _ => Ok(()),
            };
            calls.push(arguments);
            assert!(result.is_ok(), "synthetic config dispatch must succeed");
            0
        },
    )?;
    assert!(answers.is_empty());
    assert_eq!(calls.len(), 11);
    let destinations: Vec<_> = calls
        .iter()
        .filter(|call| call.get(1).is_some_and(|word| word == "download"))
        .filter_map(|call| {
            call.iter()
                .position(|word| word == "-o")
                .and_then(|index| call.get(index + 1))
                .cloned()
        })
        .collect();
    assert_eq!(
        destinations,
        [
            initial.as_os_str().to_owned(),
            OsString::from(explicit),
            OsString::from(relative),
            context.paths.output.as_os_str().to_owned(),
            context.paths.output.as_os_str().to_owned(),
        ]
    );
    assert_eq!(
        calls[2],
        ["mb", "config", "set", "download_path", &initial_text].map(OsString::from)
    );
    let folder_prompts: Vec<_> = prompts
        .iter()
        .filter(|question| question.starts_with("Output directory"))
        .collect();
    assert_eq!(folder_prompts.len(), 5);
    for (prompt, expected) in folder_prompts.iter().zip([
        initial_text.clone(),
        initial_text.clone(),
        relative.to_owned(),
        context.paths.output.display().to_string(),
        context.paths.output.display().to_string(),
    ]) {
        assert!(prompt.contains(&format!("[{expected}]")));
    }
    assert!(prompts.iter().any(|prompt| {
        prompt.starts_with("Default download folder")
            && prompt.contains(&format!("[{initial_text}]"))
    }));
    assert!(context.config_store.load()?.0.download_path.is_empty());
    assert!(!context.paths.output.exists());
    Ok(())
}

#[test]
fn folder_wizards_refuse_unusable_snapshots_without_stranding_settings() -> Result<()> {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join(".ci-work/menu-folder-default");
    fs::create_dir_all(&base)?;
    for busy in [true, false] {
        let scratch = crate::test_support::tempdir_in(&base)?;
        let mut context = Context::test_context(scratch.path());
        let stdout = Capture::default();
        let stderr = Capture::default();
        context.output = Output::with_writers(false, false, stdout, stderr.clone());
        context.config_store.set("download_path", "saved folder")?;
        context.config_store = context.config_store.with_test_lock_timeout(Duration::ZERO);
        let owner = if busy {
            Some(Store::new(context.paths.config()).lock()?)
        } else {
            fs::write(context.paths.config(), b"synthetic invalid config")?;
            None
        };
        let before = fs::read(context.paths.config())?;
        // Download and folder-setting wizard must return immediately; config
        // path and recovery still dispatch through the ordinary settings menu.
        let mut answers = VecDeque::from([
            "1",
            "2",
            "https://mega.nz/file/ID#KEY",
            "",
            "7",
            "2",
            "11",
            "15",
            "--reset",
            "exit",
        ]);
        let mut calls = Vec::new();
        let mut prompts = Vec::new();
        run_in_context(
            &context,
            &cli()?,
            |prompt, _| {
                prompts.push(prompt.to_owned());
                Ok(answers
                    .pop_front()
                    .map(|value| Zeroizing::new(value.to_owned())))
            },
            |arguments| {
                calls.push(arguments);
                0
            },
        )?;
        assert!(answers.is_empty());
        assert_eq!(
            calls,
            [
                vec!["mb", "info", "https://mega.nz/file/ID#KEY"]
                    .into_iter()
                    .map(OsString::from)
                    .collect::<Vec<_>>(),
                vec!["mb", "config", "path"]
                    .into_iter()
                    .map(OsString::from)
                    .collect::<Vec<_>>(),
                vec!["mb", "config", "recover", "--reset"]
                    .into_iter()
                    .map(OsString::from)
                    .collect::<Vec<_>>()
            ]
        );
        assert!(!prompts.iter().any(|prompt| {
            prompt.starts_with("Output directory") || prompt.starts_with("Default download folder")
        }));
        let output = stderr.0.lock().map_err(crate::error::poisoned)?;
        let rendered = String::from_utf8_lossy(&output);
        assert_eq!(
            rendered.matches("Cannot read the current download folder").count(),
            2
        );
        assert_eq!(fs::read(context.paths.config())?, before);
        assert!(!context.paths.output.exists());
        drop(owner);
    }
    Ok(())
}

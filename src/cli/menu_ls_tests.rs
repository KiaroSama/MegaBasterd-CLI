//! The account menu can list the default Cloud Drive without arguments.

use std::{collections::VecDeque, io, path::Path};

use clap::Parser;
use zeroize::Zeroizing;

use super::{ACCOUNTS, QUEUE, generic_with, run_with};
use crate::{
    cli::{
        args::{Cli, Command},
        auto_account_peer_tests::Capture,
    },
    terminal::output::Output,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn list_cloud_files_accepts_enter_and_explicit_paths_through_the_menu() -> TestResult {
    for (answer, expected, expected_all) in [
        ("", "", false),
        ("  ", "", false),
        ("\"folder with spaces\"", "folder with spaces", false),
        ("--all", "", true),
    ] {
        let mut script = VecDeque::from(["4", "8", answer, "0", "exit"]);
        let output = Output::with_writers(false, false, Capture::default(), Capture::default());
        let mut calls = Vec::new();
        run_with(
            &output,
            Path::new("output"),
            |question, _| {
                if question.starts_with("Arguments for mb ls") {
                    assert!(question.contains("Enter lists Cloud Drive"));
                }
                Ok(script.pop_front().map(|text| Zeroizing::new(text.to_owned())))
            },
            |arguments| {
                calls.push(arguments);
                0
            },
        )?;
        assert_eq!(calls.len(), 1);
        let arguments = calls
            .pop()
            .ok_or_else(|| io::Error::other("No listing command"))?;
        let parsed = Cli::try_parse_from(arguments)?;
        match parsed.command {
            Some(Command::Ls { path, all, .. }) => {
                assert_eq!(path, expected);
                assert_eq!(all, expected_all);
            }
            _ => return Err(io::Error::other("Expected the List cloud files command").into()),
        }
        assert!(script.is_empty());
    }
    Ok(())
}

#[test]
fn blank_search_and_watch_and_list_cancellation_keep_existing_menu_behavior() -> TestResult {
    let output = Output::with_writers(false, false, Capture::default(), Capture::default());
    let listing = ACCOUNTS
        .iter()
        .find(|entry| entry.command == ["ls"])
        .ok_or_else(|| io::Error::other("Listing menu entry missing"))?;
    for (input, keep_menu) in [
        (Some("0"), true),
        (Some("back"), true),
        (Some("exit"), false),
        (None, false),
    ] {
        let mut calls = 0;
        assert_eq!(
            generic_with(
                &output,
                listing,
                |_| Ok(input.map(str::to_owned)),
                |_| {
                    calls += 1;
                    0
                },
            )?,
            keep_menu
        );
        assert_eq!(calls, 0, "Canceled listing reached command dispatch");
    }
    for entry in [
        ACCOUNTS
            .iter()
            .find(|entry| entry.command == ["search"])
            .ok_or_else(|| io::Error::other("Search menu entry missing"))?,
        QUEUE
            .iter()
            .find(|entry| entry.command == ["watch"])
            .ok_or_else(|| io::Error::other("Watch menu entry missing"))?,
    ] {
        let mut calls = 0;
        assert!(generic_with(
            &output,
            entry,
            |_| Ok(Some(String::new())),
            |_| {
                calls += 1;
                0
            },
        )?);
        assert_eq!(calls, 0, "Blank non-list input reached command dispatch");
    }
    Ok(())
}

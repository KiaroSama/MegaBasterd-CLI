//! Settings shortcuts must validate numeric choices before leaving the wizard.
use super::{Outcome, Wizard, run_with};
use crate::error::Result;
use std::{ffi::OsString, path::Path};
use zeroize::Zeroizing;

fn simulate(
    wizard: Wizard,
    lines: &[&str],
    prompt: &str,
    default: &str,
) -> Result<(Outcome, Vec<String>)> {
    let mut lines = lines.iter().copied();
    let mut notices = Vec::new();
    let outcome = run_with(
        wizard,
        Path::new("synthetic-output"),
        |question, secret| {
            assert!(!secret);
            assert!(question.starts_with(prompt), "{question}");
            assert!(question.contains(default), "{question}");
            Ok(lines.next().map(|line| Zeroizing::new(line.to_owned())))
        },
        |notice| {
            notices.push(notice.to_owned());
            Ok(())
        },
    )?;
    assert!(lines.next().is_none(), "wizard left expected answers unread");
    Ok((outcome, notices))
}

fn ready(outcome: Outcome, key: &str, value: &str) {
    let Outcome::Ready(args) = outcome else {
        panic!("expected a valid setting command");
    };
    assert_eq!(args, ["mb", "config", "set", key, value].map(OsString::from));
}

#[test]
fn settings_worker_count_reprompts_without_leaving_the_shortcut() -> Result<()> {
    let (outcome, notices) = simulate(
        Wizard::DownloadWorkers,
        &["65", "abc", "+0", "64"],
        "Download workers",
        "[8]",
    )?;
    ready(outcome, "max_workers", "64");
    assert_eq!(notices, ["Enter a worker count between 1 and 64."; 3]);
    let (outcome, notices) = simulate(Wizard::DownloadWorkers, &[""], "Download workers", "[8]")?;
    ready(outcome, "max_workers", "8");
    assert!(notices.is_empty());
    let (outcome, notices) = simulate(
        Wizard::DownloadWorkers,
        &["65", "0"],
        "Download workers",
        "[8]",
    )?;
    assert!(matches!(outcome, Outcome::Back));
    assert_eq!(notices.len(), 1);
    Ok(())
}

#[test]
fn settings_speed_limit_reprompts_but_preserves_fractional_and_zero_values() -> Result<()> {
    let (outcome, notices) = simulate(
        Wizard::SpeedLimit,
        &["-1", "abc", "0.5"],
        "Speed limit KB/s",
        "[0]",
    )?;
    ready(outcome, "speed_limit_kbps", "0.5");
    assert_eq!(
        notices,
        ["Enter a supported nonnegative speed limit (0 = unlimited)."; 2]
    );
    for (answer, expected) in [("0", "0"), ("", "0"), ("1e3", "1e3")] {
        let (outcome, notices) =
            simulate(Wizard::SpeedLimit, &[answer], "Speed limit KB/s", "[0]")?;
        ready(outcome, "speed_limit_kbps", expected);
        assert!(notices.is_empty());
    }
    for answer in ["back", "exit"] {
        let (outcome, notices) =
            simulate(Wizard::SpeedLimit, &["-1", answer], "Speed limit KB/s", "[0]")?;
        assert!(if answer == "back" {
            matches!(outcome, Outcome::Back)
        } else {
            matches!(outcome, Outcome::Quit)
        });
        assert_eq!(notices.len(), 1);
    }
    let (outcome, notices) = simulate(Wizard::SpeedLimit, &["-1"], "Speed limit KB/s", "[0]")?;
    assert!(matches!(outcome, Outcome::Quit));
    assert_eq!(notices.len(), 1);
    Ok(())
}

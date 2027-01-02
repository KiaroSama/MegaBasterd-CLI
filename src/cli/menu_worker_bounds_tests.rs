//! Worker and parallel count bounds at the interactive wizard boundary.
#![allow(clippy::unwrap_used)]

use super::{Outcome, Wizard, run_with};
use std::{collections::VecDeque, ffi::OsString, path::Path};
use zeroize::Zeroizing;

fn check(
    wizard: Wizard,
    inputs: &[(&str, &str)],
    expected_workers: &str,
    expected_parallel: &str,
    expected_notices: &[&str],
) {
    let mut script = VecDeque::from(inputs.to_vec());
    let mut notices = Vec::new();
    let outcome = run_with(
        wizard,
        Path::new("synthetic-output"),
        |question, _| {
            let (label, answer) = script.pop_front().unwrap();
            assert!(question.starts_with(label), "{question}");
            Ok(Some(Zeroizing::new(answer.to_owned())))
        },
        |notice| {
            notices.push(notice.to_owned());
            Ok(())
        },
    )
    .unwrap();
    assert!(script.is_empty());
    let Outcome::Ready(args) = outcome else {
        panic!("expected completed wizard");
    };
    assert!(args.windows(2).any(|pair| {
        pair == [OsString::from("-w"), OsString::from(expected_workers)]
    }));
    assert!(args.windows(2).any(|pair| {
        pair == [OsString::from("-P"), OsString::from(expected_parallel)]
    }));
    assert!(args.windows(2).any(|pair| {
        pair == [OsString::from("-l"), OsString::from("0")]
    }));
    assert_eq!(
        notices.iter().map(String::as_str).collect::<Vec<_>>(),
        expected_notices
    );
}

#[test]
fn rejects_out_of_range_download_counts_without_advancing() {
    check(
        Wizard::Download,
        &[
            ("MEGA link(s)", "SYNTHETIC"),
            ("Output directory", ""),
            ("Workers per file", "65"),
            ("Workers per file", "4294967296"),
            ("Workers per file", "+۰"),
            ("Workers per file", "۶۴"),
            ("Parallel files", "33"),
            ("Parallel files", "3_2"),
            ("Speed limit", "0"),
            ("Link password", ""),
            ("Rename single file", ""),
            ("Proxy URL", ""),
            ("Skip final integrity", "n"),
        ],
        "64",
        "32",
        &[
            "Enter a worker count between 1 and 64.",
            "Enter a worker count between 1 and 64.",
            "Enter a worker count between 1 and 64.",
            "Enter a parallel file count between 1 and 32.",
        ],
    );
}

#[test]
fn rejects_out_of_range_upload_counts_and_preserves_back_and_defaults() {
    check(
        Wizard::Upload,
        &[
            ("Local file/folder", "synthetic-path"),
            ("Account email/label", ""),
            ("Remote target folder", ""),
            ("Workers per file", "65"),
            ("Workers per file", "64"),
            ("Parallel files", "33"),
            ("Parallel files", "0"),
            ("Workers per file", ""),
            ("Parallel files", "32"),
            ("Upload speed limit", "0"),
            ("Keep folder structure", ""),
            ("Auto-pick account", ""),
            ("Create public links", ""),
            ("Vault passphrase", ""),
            ("Extra upload options", ""),
        ],
        "64",
        "32",
        &[
            "Enter a worker count between 1 and 64.",
            "Enter a parallel file count between 1 and 32.",
        ],
    );
}

//! Upload wizard path argument boundaries without dispatching an upload.
#![allow(clippy::unwrap_used)]

use super::{Outcome, Wizard, run_with};
use std::{ffi::OsString, fs, path::Path};
use zeroize::Zeroizing;

fn upload_arguments(root: &Path, paths: &str) -> Vec<OsString> {
    let mut answers = [paths, "", "", "3", "2", "0", "", "n", "n", "", ""].into_iter();
    let outcome = run_with(
        Wizard::Upload,
        root,
        |_, _| Ok(answers.next().map(|answer| Zeroizing::new(answer.to_owned()))),
        |notice| panic!("Unexpected wizard notice: {notice}"),
    )
    .unwrap();
    assert!(answers.next().is_none());
    match outcome {
        Outcome::Ready(args) => args,
        _ => panic!("Expected completed upload wizard"),
    }
}

fn assert_paths(root: &Path, input: &str, expected: &[&str]) {
    let mut prefix = vec![OsString::from("mb"), OsString::from("upload")];
    prefix.extend(expected.iter().copied().map(OsString::from));
    let args = upload_arguments(root, input);
    assert_eq!(&args[..prefix.len()], prefix.as_slice());
    assert_eq!(
        &args[prefix.len()..],
        ["-w", "3", "-P", "2", "-l", "0", "--keep-structure"].map(OsString::from)
    );
}

fn quoted(path: &Path) -> String {
    format!(
        "\"{}\"",
        path.to_str()
            .unwrap()
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
    )
}

#[test]
fn upload_wizard_preserves_existing_raw_paths_and_multiple_argument_syntax() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join(".ci-work/menu-upload-path");
    fs::create_dir_all(&base).unwrap();
    let scratch = crate::test_support::tempdir_in(base).unwrap();
    let root = scratch.path();
    let file = root.join("upload file  with spaces.txt");
    let folder = root.join("upload folder with spaces");
    fs::write(&file, b"synthetic upload source").unwrap();
    fs::create_dir(&folder).unwrap();
    for path in [&file, &folder] {
        let raw = path.to_str().unwrap();
        assert_paths(root, raw, &[raw]);
        assert_paths(root, &quoted(path), &[raw]);
    }
    let pair = format!("{} {}", quoted(&file), quoted(&folder));
    assert_paths(
        root,
        &pair,
        &[file.to_str().unwrap(), folder.to_str().unwrap()],
    );
    assert_paths(root, "missing-alpha", &["missing-alpha"]);
    assert_paths(
        root,
        "missing-alpha missing-beta",
        &["missing-alpha", "missing-beta"],
    );
    assert_paths(
        root,
        "missing-alpha 'missing-beta",
        &["missing-alpha", "'missing-beta"],
    );
    #[cfg(unix)]
    {
        let escaped = root.join("literal\\backslash.txt");
        fs::write(&escaped, b"synthetic upload source").unwrap();
        let raw = escaped.to_str().unwrap();
        assert_paths(root, raw, &[raw]);
    }
}

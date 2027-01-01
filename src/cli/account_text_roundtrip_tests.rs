//! Offline synthetic fixtures for the literal account text format.
#![allow(clippy::unwrap_used)]

use std::{fs, path::Path};

use super::{export, import};
use crate::{
    cli::{auto_account_peer_tests::Capture, context::Context},
    error::Error,
    storage::{accounts::Accounts, vault::Vault},
    terminal::output::Output,
};

const FIXTURE_VAULT: &str = "synthetic fixture phrase";

fn fixture_root() -> std::path::PathBuf {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join(".ci-work/account-text-roundtrip");
    fs::create_dir_all(&base).unwrap();
    base
}

fn captured_context(root: &Path) -> (Context, Capture, Capture) {
    let stdout = Capture::default();
    let stderr = Capture::default();
    let mut context = Context::test_context(root);
    context.output = Output::with_writers(true, true, stdout.clone(), stderr.clone());
    (context, stdout, stderr)
}

#[test]
fn literal_account_text_roundtrips_whitespace_and_preserves_skip_counts() {
    let base = fixture_root();
    let initial = crate::test_support::tempdir_in(&base).unwrap();
    let imported = crate::test_support::tempdir_in(&base).unwrap();
    let source = initial.path().join("input.txt");
    let target = initial.path().join("export.txt");
    let first = "\t  example-field\u{00a0}";
    let second = "   ";
    let input = format!(
        concat!(
            "  one@example.invalid  #{}\r\n\r\n",
            "two@example.invalid#{}\nmissing delimiter\n",
            "#missing identity\nempty@example.invalid#\n",
            "one@example.invalid#duplicate\n"
        ),
        first,
        second
    );
    fs::write(&source, &input).unwrap();

    let (mut context, stdout, stderr) = captured_context(initial.path());
    import(&mut context, &source, Some(FIXTURE_VAULT)).unwrap();
    let report: serde_json::Value = serde_json::from_slice(&stdout.0.lock().unwrap()).unwrap();
    assert_eq!(report, serde_json::json!({"added": 2, "skipped": 4}));
    assert!(stderr.0.lock().unwrap().is_empty());
    assert_eq!(fs::read(&source).unwrap(), input.as_bytes());

    let vault = Vault::new(FIXTURE_VAULT);
    for (email, expected) in [
        ("one@example.invalid", first),
        ("two@example.invalid", second),
    ] {
        let account = context.accounts().find(Some(email)).unwrap();
        assert_eq!(
            Accounts::password(&account, &vault).unwrap().as_str(),
            expected
        );
    }
    let before_accounts = fs::read(context.paths.accounts()).unwrap();
    stdout.0.lock().unwrap().clear();
    export(&mut context, &target, false, Some(FIXTURE_VAULT)).unwrap();
    let expected = format!("one@example.invalid#{first}\ntwo@example.invalid#{second}\n");
    assert_eq!(fs::read(&target).unwrap(), expected.as_bytes());
    assert_eq!(fs::read(context.paths.accounts()).unwrap(), before_accounts);
    let output = String::from_utf8(stdout.0.lock().unwrap().clone()).unwrap();
    assert!(!output.contains("example-field"));
    assert!(!output.contains(FIXTURE_VAULT));
    assert!(stderr.0.lock().unwrap().is_empty());

    let (mut other, stdout, stderr) = captured_context(imported.path());
    import(&mut other, &target, Some(FIXTURE_VAULT)).unwrap();
    let report: serde_json::Value = serde_json::from_slice(&stdout.0.lock().unwrap()).unwrap();
    assert_eq!(report, serde_json::json!({"added": 2, "skipped": 0}));
    for (email, expected) in [
        ("one@example.invalid", first),
        ("two@example.invalid", second),
    ] {
        let account = other.accounts().find(Some(email)).unwrap();
        assert_eq!(
            Accounts::password(&account, &vault).unwrap().as_str(),
            expected
        );
    }
    assert_eq!(fs::read(&target).unwrap(), expected.as_bytes());
    assert!(stderr.0.lock().unwrap().is_empty());
}

#[test]
fn literal_import_splits_only_the_first_delimiter() {
    let root = crate::test_support::tempdir_in(fixture_root()).unwrap();
    let source = root.path().join("input.txt");
    fs::write(&source, b"three@example.invalid#  example#field  \n").unwrap();
    let (mut context, stdout, stderr) = captured_context(root.path());
    import(&mut context, &source, Some(FIXTURE_VAULT)).unwrap();
    let report: serde_json::Value = serde_json::from_slice(&stdout.0.lock().unwrap()).unwrap();
    assert_eq!(report, serde_json::json!({"added": 1, "skipped": 0}));
    let account = context
        .accounts()
        .find(Some("three@example.invalid"))
        .unwrap();
    let vault = Vault::new(FIXTURE_VAULT);
    assert_eq!(
        Accounts::password(&account, &vault).unwrap().as_str(),
        "  example#field  "
    );
    assert!(stderr.0.lock().unwrap().is_empty());
}

#[test]
fn unrepresentable_text_exports_refuse_before_any_target_write() {
    let base = fixture_root();
    for (email, field) in [
        ("one@example.invalid", ""),
        ("two@example.invalid", "example-field\r"),
        ("three@example.invalid", "example-field\n"),
        ("four@example.invalid", "example#field"),
        ("five#tag@example.invalid", "example-field"),
    ] {
        let root = crate::test_support::tempdir_in(&base).unwrap();
        let (mut context, stdout, stderr) = captured_context(root.path());
        let vault = Vault::new(FIXTURE_VAULT);
        // A representable preceding entry must not be partially written.
        assert!(
            context
                .accounts()
                .add("first@example.invalid", "ordinary fixture", None, false, &vault)
                .unwrap()
        );
        assert!(
            context
                .accounts()
                .add(email, field, None, false, &vault)
                .unwrap()
        );
        let before_accounts = fs::read(context.paths.accounts()).unwrap();
        let target = root.path().join("export.txt");
        let absent = export(&mut context, &target, false, Some(FIXTURE_VAULT)).unwrap_err();
        assert!(matches!(absent, Error::Invalid(_)));
        assert!(!target.exists());
        fs::write(&target, b"pre-existing synthetic marker").unwrap();
        let forced = export(&mut context, &target, true, Some(FIXTURE_VAULT)).unwrap_err();
        assert!(matches!(&forced, Error::Invalid(_)));
        let diagnostic = forced.to_string();
        assert!(!diagnostic.contains(email));
        assert!(!diagnostic.contains("example-field"));
        assert!(!diagnostic.contains(FIXTURE_VAULT));
        assert_eq!(fs::read(&target).unwrap(), b"pre-existing synthetic marker");
        assert_eq!(fs::read(context.paths.accounts()).unwrap(), before_accounts);
        assert!(stdout.0.lock().unwrap().is_empty());
        assert!(stderr.0.lock().unwrap().is_empty());
    }
}

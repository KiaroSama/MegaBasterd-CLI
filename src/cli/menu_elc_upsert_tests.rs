#![allow(clippy::unwrap_used)]

use std::{collections::VecDeque, ffi::OsString, fs, path::Path};

use clap::Parser;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::{
    cli::{
        args::{Cli, Command},
        auto_account_peer_tests::Capture,
        context::Context,
    },
    storage::{config_store::ConfigStore, files::Store},
    terminal::output::Output,
};

fn with_context(test: impl FnOnce(&Context, &Capture)) {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join(".ci-work/menu-elc-upsert");
    fs::create_dir_all(&base).unwrap();
    let scratch = crate::test_support::tempdir_in(base).unwrap();
    let mut context = Context::test_context(scratch.path());
    let stderr = Capture::default();
    context.output = Output::with_writers(false, false, Capture::default(), stderr.clone());
    test(&context, &stderr);
}

fn write_data(context: &Context, data: Value) -> Vec<u8> {
    let path = context.config_store.path();
    let bytes = serde_json::to_vec(&json!({"version": 2, "data": data})).unwrap();
    Store::new(path).lock().unwrap().write_bytes(&bytes).unwrap();
    bytes
}

fn read_data(context: &Context) -> Value {
    let document: Value =
        serde_json::from_slice(&fs::read(context.config_store.path()).unwrap()).unwrap();
    document["data"].clone()
}

fn menu(context: &Context, answers: &[&str], dispatch: impl FnMut(Vec<OsString>) -> i32) {
    let cli = Cli::try_parse_from(["mb"]).unwrap();
    let mut answers: VecDeque<_> = answers.iter().copied().collect();
    super::run_in_context(
        context,
        &cli,
        |_, _| {
            Ok(answers
                .pop_front()
                .map(|value| Zeroizing::new(value.to_owned())))
        },
        dispatch,
    )
    .unwrap();
    assert!(answers.is_empty());
}

#[test]
fn wizard_adds_and_updates_one_host_without_replacing_siblings_or_raw_fields() {
    with_context(|context, stderr| {
        let initial = json!({
            "elc_accounts": {
                "old.invalid": {
                    "user": "synthetic-old-user",
                    "api_key": "synthetic-old-key",
                    "extension": "retained"
                }
            },
            "future_setting": {"preserve": true},
            "max_workers": "invalid-but-unrelated"
        });
        write_data(context, initial.clone());
        menu(
            context,
            &[
                "7",
                "5",
                "new.invalid",
                "synthetic-new-user",
                "synthetic-new-key",
                "5",
                "old.invalid",
                "synthetic-updated-user",
                "synthetic-updated-key",
                "exit",
            ],
            |_| panic!("ELC wizard must not dispatch the whole-map replacement"),
        );
        let mut expected = initial;
        expected["elc_accounts"]["new.invalid"] =
            json!({"user":"synthetic-new-user","api_key":"synthetic-new-key"});
        expected["elc_accounts"]["old.invalid"]["user"] = json!("synthetic-updated-user");
        expected["elc_accounts"]["old.invalid"]["api_key"] = json!("synthetic-updated-key");
        assert_eq!(read_data(context), expected);
        let rendered = String::from_utf8(stderr.0.lock().unwrap().clone()).unwrap();
        assert_eq!(
            rendered.matches("Command finished with exit code 0.").count(),
            2
        );
        assert!(!rendered.contains("synthetic-"));
    });
}

#[test]
fn malformed_existing_elc_map_is_not_erased_and_advanced_set_retains_replace_semantics() {
    with_context(|context, stderr| {
        let invalid = json!({"elc_accounts":{"old.invalid":{"user":42}}});
        let before = write_data(context, invalid);
        menu(
            context,
            &["7", "5", "new.invalid", "synthetic-user", "synthetic-key", "exit"],
            |_| panic!("ELC wizard must not dispatch the whole-map replacement"),
        );
        assert_eq!(fs::read(context.config_store.path()).unwrap(), before);
        let rendered = String::from_utf8(stderr.0.lock().unwrap().clone()).unwrap();
        assert!(rendered.contains("Existing ELC configuration is invalid"));
        assert!(rendered.contains("Command finished with exit code 2."));
        assert!(!rendered.contains("synthetic-"));
        write_data(
            context,
            json!({"elc_accounts":{"old.invalid":{"user":"old","api_key":"old"}}}),
        );
        let mut calls = 0;
        menu(
            context,
            &[
                "8",
                r#"config set elc_accounts '{"replacement.invalid":{"user":"new","api_key":"new"}}'"#,
                "exit",
            ],
            |arguments| {
                calls += 1;
                let cli = Cli::try_parse_from(arguments).unwrap();
                let Some(Command::Config(command)) = cli.command else {
                    panic!("expected explicit config command");
                };
                crate::cli::config::dispatch(context, command).unwrap();
                0
            },
        );
        assert_eq!(calls, 1);
        assert_eq!(
            read_data(context)["elc_accounts"],
            json!({"replacement.invalid":{"user":"new","api_key":"new"}})
        );
    });
}

#[test]
fn wizard_upsert_obeys_config_lock_and_rejects_invalid_input_without_writing() {
    with_context(|context, _| {
        let before = write_data(context, json!({"unrelated": true}));
        let path = context.config_store.path();
        let store = ConfigStore::new(path).with_test_lock_timeout(std::time::Duration::ZERO);
        let owner = Store::new(path).lock().unwrap();
        let input = r#"{"new.invalid":{"user":"synthetic-user","api_key":"synthetic-key"}}"#;
        assert!(matches!(
            store.upsert_elc_host(input),
            Err(crate::error::Error::Busy(_))
        ));
        assert_eq!(fs::read(path).unwrap(), before);
        drop(owner);
        assert!(store.upsert_elc_host(r#"{"new.invalid":{"user":"u"}}"#).is_err());
        assert_eq!(fs::read(path).unwrap(), before);
        store.upsert_elc_host(input).unwrap();
        assert_eq!(read_data(context)["unrelated"], true);
        assert_eq!(
            read_data(context)["elc_accounts"]["new.invalid"]["api_key"],
            "synthetic-key"
        );
    });
}

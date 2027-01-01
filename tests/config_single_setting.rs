//! A setting edit is not an implicit configuration migration.
#![allow(clippy::unwrap_used)]

use std::{fs, path::Path};

use megabasterd_cli::storage::{
    config::Config,
    config_store::ConfigStore,
    files::{STORE_VERSION, Store},
};
use serde_json::{Value, json};

#[test]
fn setting_edits_preserve_unrelated_raw_values_until_explicit_migration() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join(".ci-work/config-single-setting");
    fs::create_dir_all(&base).unwrap();
    let scratch = private_tempfile::tempdir_in(base).unwrap();
    let path = scratch.path().join("private/config.json");
    let store = ConfigStore::new(&path);
    let original = json!({
        "future_ui_meta": {"layout": ["left", {"scale": 2}]},
        "chunk_size_kb": 2048,
        "streaming_port": 0,
        "log_level": "info",
        "user_agent": "MegaBasterd-CLI/1.0",
        "max_workers": 4,
        "upload_log_path": "synthetic-output.log"
    });
    Store::new(&path).lock().unwrap().save(&original).unwrap();
    let read = || {
        let document: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(document["version"], STORE_VERSION);
        document["data"].clone()
    };

    store.set("max_workers", "12").unwrap();
    let first = read();
    assert_eq!(first["max_workers"], 12);
    for (key, value) in original.as_object().unwrap() {
        if key != "max_workers" {
            assert_eq!(&first[key], value, "unrelated setting {key}");
        }
    }
    assert_eq!(first["upload_workers"], Config::default().upload_workers);
    let (runtime, warnings) = store.load().unwrap();
    assert_eq!(runtime.max_workers, 12);
    assert_eq!(runtime.streaming_port, Config::default().streaming_port);
    assert_eq!(runtime.log_level, "INFO");
    assert!(runtime.user_agent.is_empty());
    assert_eq!(warnings.len(), 3);

    store.unset("upload_log_path").unwrap();
    let second = read();
    assert!(second["upload_log_path"].is_null());
    for (key, value) in first.as_object().unwrap() {
        if key != "upload_log_path" {
            assert_eq!(&second[key], value, "unrelated setting {key}");
        }
    }
    // A requested key still goes through its typed validation and normalization.
    store.set("log_level", "info").unwrap();
    let third = read();
    assert_eq!(third["log_level"], "INFO");
    for (key, value) in second.as_object().unwrap() {
        if key != "log_level" {
            assert_eq!(&third[key], value, "unrelated setting {key}");
        }
    }
    let before_invalid = fs::read(&path).unwrap();
    assert!(store.set("streaming_port", "70000").is_err());
    assert_eq!(fs::read(&path).unwrap(), before_invalid);
    assert!(store.unset("max_workers").is_err());
    assert_eq!(fs::read(&path).unwrap(), before_invalid);

    assert_eq!(store.migrate().unwrap(), ["chunk_size_kb", "future_ui_meta"]);
    let migrated = read();
    assert!(migrated.get("future_ui_meta").is_none());
    assert!(migrated.get("chunk_size_kb").is_none());
    assert_eq!(migrated["streaming_port"], Config::default().streaming_port);
    assert_eq!(migrated["user_agent"], "");
    assert_eq!(migrated["max_workers"], 12);
    assert_eq!(migrated["log_level"], "INFO");
    assert!(migrated["upload_log_path"].is_null());
    assert!(store.load().unwrap().1.is_empty());
    let committed = fs::read(&path).unwrap();
    assert!(store.migrate().unwrap().is_empty());
    assert_eq!(fs::read(&path).unwrap(), committed);

    let missing = scratch.path().join("missing/config.json");
    ConfigStore::new(&missing).set("max_workers", "12").unwrap();
    let document: Value = serde_json::from_slice(&fs::read(missing).unwrap()).unwrap();
    let expected = Config {
        max_workers: 12,
        ..Config::default()
    };
    assert_eq!(document["data"], expected.value().unwrap());
}

#[path = "common/private_tempfile.rs"]
mod private_tempfile;

//! Object-valued command input uses the same decoded-key uniqueness as saved JSON.
use megabasterd_cli::{
    error::{Error, Result},
    platform::process::{self, ProcessOutput},
    storage::{config::Config, config_store::ConfigStore, paths::Paths},
    transfers::control::Control,
};
use std::{fs, path::Path, process::Command, time::Duration};

const DUPLICATE_ROOT: &str =
    r#"{"first.invalid":{"label":"sample-one"},"first.invalid":{"label":"sample-two"}}"#;
const DUPLICATE_NESTED: &str =
    r#"{"first.invalid":{"label":"sample-one","\u006cabel":"sample-two"}}"#;
const DISTINCT_SIBLINGS: &str =
    r#"{"first.invalid":{"label":"sample-one"},"second.invalid":{"label":"sample-two"}}"#;
const INVALID_DIAGNOSTIC: &str = "Expected a valid number or JSON object";

#[test]
fn duplicate_object_text_refuses_before_config_or_store_mutation() -> Result<()> {
    let mut config = Config::default();
    let original = config.value()?;
    let scratch = private_tempfile::tempdir()?;
    let path = scratch.path().join("config.json");
    let store = ConfigStore::new(&path);
    for text in [DUPLICATE_ROOT, DUPLICATE_NESTED] {
        assert!(matches!(
            config.set_text("elc_accounts", text),
            Err(Error::Invalid(message)) if message == INVALID_DIAGNOSTIC
        ));
        assert_eq!(config.value()?, original);
        assert!(matches!(
            store.set("elc_accounts", text),
            Err(Error::Invalid(message)) if message == INVALID_DIAGNOSTIC
        ));
        assert!(!path.exists());
    }
    config.set_text("elc_accounts", DISTINCT_SIBLINGS)?;
    let expected = serde_json::from_str::<serde_json::Value>(DISTINCT_SIBLINGS)?;
    assert_eq!(config.value()?["elc_accounts"], expected);
    store.set("elc_accounts", DISTINCT_SIBLINGS)?;
    assert_eq!(store.load()?.0.value()?["elc_accounts"], expected);
    let prior = fs::read(&path)?;
    for text in [DUPLICATE_ROOT, DUPLICATE_NESTED] {
        assert!(store.set("elc_accounts", text).is_err());
        assert_eq!(fs::read(&path)?, prior);
        assert!(config.set_text("elc_accounts", text).is_err());
        assert_eq!(config.value()?["elc_accounts"], expected);
    }
    // The strict JSON path applies to object-valued settings only.
    config.set_text("max_workers", "12")?;
    config.set_text("speed_limit_kbps", "1.25")?;
    config.set_text("default_account", "null")?;
    config.set_text("force_smart_proxy", "yes")?;
    config.set_text("download_path", DUPLICATE_NESTED)?;
    assert_eq!(config.max_workers, 12);
    assert_eq!(config.speed_limit_kbps, 1.25);
    assert!(config.default_account.is_none());
    assert!(config.force_smart_proxy);
    assert_eq!(config.download_path, DUPLICATE_NESTED);
    Ok(())
}

fn set_command(root: &Path, text: &str) -> Result<ProcessOutput> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_mb"));
    command.current_dir(root).env_clear();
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
        .env("MEGABASTERD_USER_DIR", root.join("User"))
        .env("MEGABASTERD_LOG_DIR", root.join("Logs"))
        .args(["--no-log-file", "config", "set", "elc_accounts", text]);
    process::run_command(
        command,
        Duration::from_secs(5),
        32 * 1024,
        16 * 1024,
        &Control::new(),
        None,
    )
}

#[test]
fn cli_duplicate_object_text_is_rejected_without_creating_or_replacing_config() -> Result<()> {
    let scratch = private_tempfile::tempdir()?;
    let root = scratch.path();
    let paths = Paths {
        root: root.to_owned(),
        user: root.join("User/native-v2"),
        logs: root.join("Logs"),
        output: root.join("Output"),
    };
    let path = paths.config();
    let check_rejected = |text| -> Result<()> {
        let output = set_command(root, text)?;
        assert_eq!(output.status.code(), Some(2));
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stderr.contains(INVALID_DIAGNOSTIC));
        for surface in [&stderr, &stdout] {
            assert!(!surface.contains("Configuration setting saved"));
            assert!(!surface.contains("first.invalid"));
            assert!(!surface.contains("sample-one"));
            assert!(!surface.contains("sample-two"));
        }
        Ok(())
    };
    for text in [DUPLICATE_ROOT, DUPLICATE_NESTED] {
        check_rejected(text)?;
        assert!(!path.exists());
    }
    let valid = set_command(root, DISTINCT_SIBLINGS)?;
    assert!(valid.status.success());
    assert_eq!(
        ConfigStore::new(&path).load()?.0.value()?["elc_accounts"],
        serde_json::from_str::<serde_json::Value>(DISTINCT_SIBLINGS)?
    );
    let prior = fs::read(&path)?;
    for text in [DUPLICATE_ROOT, DUPLICATE_NESTED] {
        check_rejected(text)?;
        assert_eq!(fs::read(&path)?, prior);
    }
    Ok(())
}

#[path = "common/private_tempfile.rs"]
mod private_tempfile;

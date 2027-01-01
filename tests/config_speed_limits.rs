#![allow(clippy::unwrap_used)]

use megabasterd_cli::{
    storage::{config::Config, config_store::ConfigStore, files::Store},
    transfers::control::RateLimiter,
};
use serde_json::json;

const SPEED_KEYS: [&str; 2] = ["speed_limit_kbps", "upload_speed_limit_kbps"];

#[test]
fn config_speed_limits_match_runtime_conversion_boundary() {
    let largest_safe = f64::MAX / 1024.0;
    let first_overflow = f64::from_bits(largest_safe.to_bits() + 1);
    for (speed, accepted) in [
        (0.0, true),
        (512.0, true),
        (largest_safe, true),
        (first_overflow, false),
        (f64::MAX, false),
        (-1.0, false),
    ] {
        assert_eq!(RateLimiter::new(speed).is_ok(), accepted);
        for key in SPEED_KEYS {
            let (config, warnings) = Config::from_value(json!({(key): speed})).unwrap();
            let expected = if accepted { speed } else { 0.0 };
            assert_eq!(config.value().unwrap()[key], expected);
            if accepted {
                assert!(warnings.is_empty());
            } else {
                assert_eq!(
                    warnings,
                    [format!("Config setting {key} is invalid; using its default")]
                );
            }
        }
    }
}

#[test]
fn persisted_speed_overflow_warns_and_failed_set_preserves_raw_config() {
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(".ci-work/config-speed-limits");
    std::fs::create_dir_all(&base).unwrap();
    let scratch = private_tempfile::tempdir_in(base).unwrap();
    let store = ConfigStore::new(scratch.path().join("private/config.json"));

    for key in SPEED_KEYS {
        store.set(key, "512").unwrap();
        let before = std::fs::read(store.path()).unwrap();
        assert!(store.set(key, "1e308").is_err());
        assert_eq!(std::fs::read(store.path()).unwrap(), before);
        let (config, warnings) = store.load().unwrap();
        assert_eq!(config.value().unwrap()[key], 512.0);
        assert!(warnings.is_empty());
        store.set(key, "0").unwrap();
        assert_eq!(store.load().unwrap().0.value().unwrap()[key], 0.0);

        let input = json!({(key): 1e308, "max_workers": 12, "log_level": "INFO"});
        Store::new(store.path())
            .lock()
            .unwrap()
            .save(&input)
            .unwrap();
        let before = std::fs::read(store.path()).unwrap();
        let (config, warnings) = store.load().unwrap();
        assert_eq!(config.value().unwrap()[key], 0.0);
        assert_eq!(config.max_workers, 12);
        assert_eq!(config.log_level, "INFO");
        assert_eq!(
            warnings,
            [format!("Config setting {key} is invalid; using its default")]
        );
        assert_eq!(std::fs::read(store.path()).unwrap(), before);
        assert!(store.set(key, "1e308").is_err());
        assert_eq!(std::fs::read(store.path()).unwrap(), before);
        store.set(key, "0").unwrap();
    }
}

#[path = "common/private_tempfile.rs"]
mod private_tempfile;

//! Refuse non-UTF-8 destination identities before claiming any native path.
#![allow(clippy::unwrap_used)]

use super::*;
use crate::protocol::{metadata::DownloadSource, test_peer};
use std::{collections::BTreeMap, ffi::OsString, os::unix::ffi::OsStringExt};

fn invalid_component(prefix: &[u8], byte: u8, suffix: &[u8]) -> OsString {
    let mut name = prefix.to_vec();
    name.push(byte);
    name.extend_from_slice(suffix);
    OsString::from_vec(name)
}

fn inventory(directory: &Path) -> BTreeMap<OsString, Vec<u8>> {
    std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            (entry.file_name(), std::fs::read(entry.path()).unwrap())
        })
        .collect()
}

#[test]
fn download_rejects_native_destination_aliases_before_claim_and_preserves_existing_journals() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join(".ci-work/download-destination");
    std::fs::create_dir_all(&base).unwrap();
    let scratch = crate::test_support::tempdir_in(&base).unwrap();
    let root = scratch.path();
    let state_directory = root.join("private state");
    let ((), calls) = test_peer::with_peer(
        |_| panic!("invalid destination reached the CDN"),
        |address| {
            let info = FileInfo {
                name: "fixture.bin".into(),
                size: 17,
                raw_key: Zeroizing::new(vec![0; 32]),
                url: format!("https://testserver.com:{}/cdn", address.port()),
                handle: "fixture".into(),
                public_id: "fixture".into(),
                source: DownloadSource::Public,
            };
            let basename = root.join("file-\u{fffd}.bin");
            let nested = root.join("dir-\u{fffd}").join("file.bin");
            for destination in [&basename, &nested] {
                assert_eq!(download_destination(destination).unwrap(), *destination);
                let expected_hash =
                    hex::encode(Sha256::digest(destination.to_str().unwrap().as_bytes()));
                let journal = state_path(&state_directory, destination);
                assert_eq!(
                    journal,
                    state_directory.join(format!("{expected_hash}.json"))
                );
                let mut state = TransferState::new(
                    "download",
                    &info.source_identity().unwrap(),
                    destination,
                    info.size,
                    &info.raw_key,
                )
                .unwrap();
                state.staging_name = Some(".mb-synthetic.tmp".into());
                state.staging_identity = Some("synthetic-identity".into());
                States::new(journal)
                    .save(&state.snapshot().unwrap())
                    .unwrap();
            }
            let before = inventory(&state_directory);
            let options = DownloadOptions {
                workers: 1,
                verify: false,
                max_parallel_verifications: 1,
                overwrite: true,
                resume: true,
                keep_state: true,
                quota_wait: 0,
                quota_attempts: 1,
            };
            let mut queries = 0;
            let mut opens = 0;
            for byte in [0xfe, 0xff] {
                let invalid_paths = [
                    (
                        root.join(invalid_component(b"file-", byte, b".bin")),
                        &basename,
                    ),
                    (
                        root.join(invalid_component(b"dir-", byte, b""))
                            .join("file.bin"),
                        &nested,
                    ),
                ];
                for (destination, valid) in invalid_paths {
                    assert_ne!(destination, *valid);
                    assert!(destination.to_str().is_none());
                    // Both distinct native names used to select this valid UTF-8 journal.
                    assert_eq!(
                        state_path(&state_directory, &destination),
                        state_path(&state_directory, valid)
                    );
                    let api = Api::test_peer(address).unwrap();
                    let control = api.control.clone();
                    let progress = Progress::new(false);
                    let item = progress.add("fixture", info.size).unwrap();
                    let error = download_with_space(
                        api,
                        info.clone(),
                        &destination,
                        &state_directory,
                        &options,
                        &RateLimiter::new(0.0).unwrap(),
                        &progress,
                        item,
                        &control,
                        |_| {
                            queries += 1;
                            Err(Error::invalid("unexpected capacity query"))
                        },
                        |_, _, _| {
                            opens += 1;
                            Err(Error::invalid("unexpected staging open"))
                        },
                    )
                    .unwrap_err();
                    assert!(matches!(
                        error,
                        Error::Invalid(message)
                            if message == "Download destination must be valid UTF-8 for transfer state"
                    ));
                    assert_eq!(progress.snapshot(item).unwrap().completed, 0);
                    assert!(!destination.exists());
                }
            }
            assert_eq!((queries, opens), (0, 0));
            assert_eq!(inventory(&state_directory), before);
            let entries = std::fs::read_dir(root)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect::<Vec<_>>();
            assert_eq!(entries, [OsString::from("private state")]);
        },
    );
    assert!(calls.is_empty());
}

#[test]
fn valid_utf8_relative_destination_keeps_claim_resolution_and_historical_hash() {
    let relative = Path::new("fixture-\u{fffd}.bin");
    let expected = std::env::current_dir().unwrap().join(relative);
    let resolved = download_destination(relative).unwrap();
    assert_eq!(resolved, expected);
    let expected_hash = hex::encode(Sha256::digest(expected.to_str().unwrap().as_bytes()));
    assert_eq!(
        state_path(Path::new("state"), &resolved),
        Path::new("state").join(format!("{expected_hash}.json"))
    );
}

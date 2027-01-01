//! Exact downloaded length is mandatory even when the final disk MAC is disabled.
#![allow(clippy::unwrap_used)]

use super::*;
use crate::platform::secure_files::OutputDirectory;
use crate::protocol::{metadata::DownloadSource, test_peer};
use std::ffi::OsString;

#[test]
fn final_size_mismatch_never_publishes_even_without_mac_verification() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join(".ci-work/download-final-size");
    std::fs::create_dir_all(&base).unwrap();
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/fixtures/transfers/vectors.json")).unwrap();
    let vector = vectors["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|vector| vector["size"] == 17)
        .unwrap();
    let key = hex::decode(vector["raw_key"].as_str().unwrap()).unwrap();
    let ciphertext = include_bytes!("../../tests/fixtures/transfers/ciphertext-17.bin");
    let plaintext: Vec<u8> = (0..17).map(|index| ((13 * index + 7) % 256) as u8).collect();

    // Only our temporary clone of the owned staging file is used by the
    // local peer. It is closed before publication, including on Windows.
    for (verify, grow_stage, keep_state, corrupt_response) in [
        (false, true, true, false),
        (true, true, true, false),
        (false, true, false, false),
        (true, true, false, false),
        (false, false, true, false),
        (true, false, true, false),
        (false, false, true, true),
        (true, false, true, true),
    ] {
        let scratch = crate::test_support::tempdir_in(&base).unwrap();
        let destination = scratch.path().join("output.bin");
        std::fs::write(&destination, b"unrelated original").unwrap();
        let state_directory = scratch.path().join("private state");
        let saved_path = state_path(&state_directory, &destination);
        let stage_slot = Mutex::new(None::<(File, String, OsString)>);
        let observed = Mutex::new(None::<(String, OsString)>);

        let ((), calls) = test_peer::with_peer(
            |request| {
                assert_eq!(request.method, "GET");
                assert_eq!(request.path, "/cdn");
                assert_eq!(request.headers["range"], "bytes=0-16");
                let (stage, identity, name) = stage_slot.lock().unwrap().take().unwrap();
                assert_eq!(file_identity(&stage).unwrap(), identity);
                assert_eq!(stage.metadata().unwrap().len(), 17);
                if grow_stage {
                    // The complete valid range will be written at offset zero
                    // after this reply, without removing the trailing byte.
                    stage.set_len(18).unwrap();
                    stage.sync_all().unwrap();
                    assert_eq!(stage.metadata().unwrap().len(), 18);
                    assert_eq!(file_identity(&stage).unwrap(), identity);
                }
                drop(stage);
                *observed.lock().unwrap() = Some((identity, name));
                let mut body = ciphertext.to_vec();
                if corrupt_response {
                    body[0] ^= 1;
                }
                Some(test_peer::Response {
                    status: 206,
                    headers: vec![("Content-Range".into(), "bytes 0-16/17".into())],
                    body,
                })
            },
            |address| {
                let api = Api::test_peer(address).unwrap();
                let control = api.control.clone();
                let info = FileInfo {
                    name: "output.bin".into(),
                    size: 17,
                    raw_key: Zeroizing::new(key.clone()),
                    url: format!("https://testserver.com:{}/cdn", address.port()),
                    handle: "fixture".into(),
                    public_id: "fixture".into(),
                    source: DownloadSource::Public,
                };
                let progress = Progress::new(false);
                let item = progress.add(&info.name, info.size).unwrap();
                let options = DownloadOptions {
                    workers: 1,
                    max_parallel_verifications: 1,
                    verify,
                    overwrite: true,
                    resume: true,
                    keep_state,
                    quota_wait: 0,
                    quota_attempts: 1,
                };
                let result = download_with_space(
                    api,
                    info,
                    &destination,
                    &state_directory,
                    &options,
                    &RateLimiter::new(0.0).unwrap(),
                    &progress,
                    item,
                    &control,
                    |_| Ok(1024),
                    |directory, name, create| {
                        assert!(create);
                        let file = directory.open_file(name, create)?;
                        let identity = file_identity(&file)?;
                        *stage_slot.lock().unwrap() =
                            Some((file.try_clone()?, identity, name.to_owned()));
                        Ok(file)
                    },
                );

                let (identity, name) = observed.lock().unwrap().take().unwrap();
                let staging = destination.with_file_name(&name);
                let states = States::new(&saved_path);
                let rejected = grow_stage || (verify && corrupt_response);
                if rejected {
                    let error = result.unwrap_err();
                    if grow_stage {
                        assert!(matches!(error, Error::Integrity(message)
                            if message == "Downloaded file size differs from metadata"));
                    } else {
                        assert!(matches!(error, Error::Integrity(message)
                            if message == "On-disk MEGA MAC does not match the public file key"));
                    }
                    assert_eq!(std::fs::read(&destination).unwrap(), b"unrelated original");
                    assert_ne!(progress.snapshot(item).unwrap().status, Status::Complete);
                    if keep_state {
                        let saved = states.load().unwrap().unwrap();
                        assert_eq!(saved.staging_name.as_deref(), name.to_str());
                        assert_eq!(saved.staging_identity.as_deref(), Some(identity.as_str()));
                        assert!(saved.require_complete().is_ok());
                        let dir = OutputDirectory::open(scratch.path()).unwrap();
                        let staged = dir.open_read(&name).unwrap();
                        assert_eq!(file_identity(&staged).unwrap(), identity);
                        assert_eq!(
                            staged.metadata().unwrap().len(),
                            if grow_stage { 18 } else { 17 }
                        );
                        if grow_stage {
                            let mut expected = plaintext.clone();
                            expected.push(0);
                            assert_eq!(std::fs::read(&staging).unwrap(), expected);
                        }
                    } else {
                        assert!(!staging.exists());
                        assert!(states.load().unwrap().is_none());
                    }
                } else {
                    assert_eq!(result.unwrap(), destination);
                    let actual = std::fs::read(&destination).unwrap();
                    assert_eq!(actual.len(), 17);
                    if corrupt_response {
                        // Explicit no-MAC mode still permits an exact-length
                        // body whose authenticated contents do not match.
                        assert_ne!(actual, plaintext);
                    } else {
                        assert_eq!(actual, plaintext);
                    }
                    assert!(!staging.exists());
                    assert!(states.load().unwrap().is_none());
                    assert_eq!(progress.snapshot(item).unwrap().status, Status::Complete);
                }
            },
        );
        assert_eq!(calls.len(), 1);
        assert!(stage_slot.lock().unwrap().is_none());
    }
}

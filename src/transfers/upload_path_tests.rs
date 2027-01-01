//! Refuse source paths that cannot own the current UTF-8 upload journal.
#![allow(clippy::unwrap_used)]

use super::*;
use crate::protocol::{api::Api, auth::Session, test_peer};
use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;

fn scratch() -> crate::test_support::TempDir {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join(".ci-work/upload-path-identity");
    std::fs::create_dir_all(&base).unwrap();
    crate::test_support::tempdir_in(base).unwrap()
}

fn cloud(address: std::net::SocketAddr) -> Cloud {
    Cloud::new(
        Api::test_peer(address).unwrap(),
        Session {
            sid: "synthetic-session".into(),
            master_key: [9; 16],
            rsa_private_key: None,
            user_handle: "testuser".into(),
            email: "fixture@example.invalid".into(),
        },
    )
}

fn transfer(
    cloud: &mut Cloud,
    path: &Path,
    directory: &Path,
    vault: &Vault,
    rename: Option<&str>,
    operation: Option<&str>,
) -> Result<Uploaded> {
    let control = cloud.api.control.clone();
    let progress = Progress::new(false);
    let item = progress.add("synthetic fixture", std::fs::metadata(path)?.len())?;
    upload(
        cloud,
        path,
        "target",
        rename,
        1,
        directory,
        vault,
        true,
        operation,
        &RateLimiter::new(0.0)?,
        &progress,
        item,
        &control,
    )
}

fn old_binding(canonical: &Path, name: &str) -> String {
    serde_json::to_string(&json!([
        canonical.to_string_lossy(),
        "fixture@example.invalid",
        "testuser",
        "target",
        name,
        Option::<&str>::None
    ]))
    .unwrap()
}

fn seed(
    valid: &Path,
    directory: &Path,
    vault: &Vault,
    name: &str,
    confirmed: bool,
) -> PathBuf {
    let canonical = std::fs::canonicalize(valid).unwrap();
    assert!(canonical.to_str().is_some());
    let binding = old_binding(&canonical, name);
    let id = hex::encode(Sha256::digest(binding.as_bytes()));
    let path = directory.join(format!("{id}.json"));
    let material = [6u8; 24];
    let mut state = TransferState::new("upload", &binding, &path, 0, &material[..16]).unwrap();
    state.source_identity =
        Some(source_hash(&mut File::open(valid).unwrap(), &Control::new()).unwrap());
    state.sealed_upload_key = Some(
        vault
            .seal(&material, format!("upload:{id}").as_bytes())
            .unwrap(),
    );
    if confirmed {
        state.completion_token = Some("FCCyf3QV62uAsbARFKbVd8zWyqOQXPFgEL9i".into());
        state.registration_started = true;
        state.registered_handle = Some("AQIDBAUG".into());
    }
    States::new(&path).save(&state).unwrap();
    path
}

fn entries(directory: &Path) -> Vec<OsString> {
    let mut names = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect::<Vec<_>>();
    names.sort();
    names
}

#[test]
fn unrepresentable_native_leaf_or_parent_cannot_discard_a_valid_journal() {
    for native_leaf in [true, false] {
        let scratch = scratch();
        let (invalid, valid) = if native_leaf {
            (
                scratch
                    .path()
                    .join(OsString::from_vec(b"episode-\xff.bin".to_vec())),
                scratch.path().join("episode-�.bin"),
            )
        } else {
            let bad_parent = scratch
                .path()
                .join(OsString::from_vec(b"folder-\xfe".to_vec()));
            let good_parent = scratch.path().join("folder-�");
            std::fs::create_dir(&bad_parent).unwrap();
            std::fs::create_dir(&good_parent).unwrap();
            (
                bad_parent.join("episode.bin"),
                good_parent.join("episode.bin"),
            )
        };
        std::fs::write(&invalid, b"distinct synthetic content").unwrap();
        std::fs::write(&valid, b"").unwrap();
        let invalid_canonical = std::fs::canonicalize(&invalid).unwrap();
        let valid_canonical = std::fs::canonicalize(&valid).unwrap();
        assert_ne!(invalid_canonical, valid_canonical);
        assert!(invalid_canonical.to_str().is_none());
        assert_eq!(
            invalid_canonical.to_string_lossy(),
            valid_canonical.to_str().unwrap()
        );

        let vault = Vault::new("synthetic upload path fixture");
        for (index, rename) in [None, Some("explicit-name.bin")].into_iter().enumerate() {
            let directory = scratch.path().join(format!("states-{index}"));
            let name = filename(rename.unwrap_or(valid.file_name().unwrap().to_str().unwrap()));
            let receipt = seed(&valid, &directory, &vault, &name, false);
            let before = std::fs::read(&receipt).unwrap();
            let prior_entries = entries(&directory);
            let (result, calls) = test_peer::with_peer(
                |_| None,
                |address| {
                    transfer(&mut cloud(address), &invalid, &directory, &vault, rename, None)
                },
            );
            assert!(matches!(result, Err(Error::Invalid(message))
                if message == "Upload source path is not valid UTF-8"));
            assert!(calls.is_empty());
            assert_eq!(std::fs::read(&receipt).unwrap(), before);
            assert_eq!(entries(&directory), prior_entries);

            let untouched = scratch.path().join(format!("no-fence-{index}"));
            let (result, calls) = test_peer::with_peer(
                |_| None,
                |address| {
                    transfer(
                        &mut cloud(address),
                        &invalid,
                        &untouched,
                        &vault,
                        rename,
                        Some("synthetic-queue-operation"),
                    )
                },
            );
            assert!(matches!(result, Err(Error::Invalid(message))
                if message == "Upload source path is not valid UTF-8"));
            assert!(calls.is_empty());
            assert!(!untouched.exists());
        }
    }
}

#[test]
fn valid_replacement_character_and_explicit_rename_keep_existing_utf8_binding() {
    let scratch = scratch();
    let valid = scratch.path().join("episode-�.bin");
    std::fs::write(&valid, b"").unwrap();
    let vault = Vault::new("synthetic upload path fixture");
    for (index, rename) in [None, Some("new-name.bin")].into_iter().enumerate() {
        let directory = scratch.path().join(format!("valid-state-{index}"));
        let name = filename(rename.unwrap_or(valid.file_name().unwrap().to_str().unwrap()));
        let receipt = seed(&valid, &directory, &vault, &name, true);
        let before = std::fs::read(&receipt).unwrap();
        let (result, calls) = test_peer::with_peer(
            |_| None,
            |address| transfer(&mut cloud(address), &valid, &directory, &vault, rename, None),
        );
        let uploaded = result.unwrap();
        assert_eq!(uploaded.handle, "AQIDBAUG");
        assert_eq!(uploaded.name, name);
        assert!(calls.is_empty());
        assert_eq!(std::fs::read(receipt).unwrap(), before);
    }
}

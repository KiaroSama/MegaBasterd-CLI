// SPDX-License-Identifier: GPL-3.0-or-later
#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};

use super::bind_download_destination_with;

#[test]
fn binds_explicit_relative_path_without_normalizing_or_creating_it() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join(".ci-work/queue-destination-unit");
    std::fs::create_dir_all(&base).unwrap();
    let scratch = crate::test_support::tempdir_in(base).unwrap();
    let cwd = scratch.path().join("admission");
    let later = scratch.path().join("later");
    std::fs::create_dir(&cwd).unwrap();
    std::fs::create_dir(&later).unwrap();
    let requested = Path::new("missing").join("..").join("downloads");
    let saved = bind_download_destination_with(&requested, || Ok(cwd.clone())).unwrap();
    assert_eq!(saved, cwd.join(&requested).to_str().unwrap());
    assert!(Path::new(&saved).is_absolute());
    assert_eq!(later.join(&saved), PathBuf::from(saved));
    assert!(!cwd.join("missing").exists());
    assert!(!cwd.join("downloads").exists());
    assert!(!later.join("downloads").exists());
}

#[test]
fn absolute_and_empty_never_need_current_directory() {
    let absolute = Path::new(env!("CARGO_MANIFEST_DIR")).join("does-not-exist");
    assert_eq!(
        bind_download_destination_with(&absolute, || panic!("absolute path needs no cwd")).unwrap(),
        absolute.to_str().unwrap()
    );
    assert_eq!(
        bind_download_destination_with(Path::new(""), || panic!("empty path needs no cwd")).unwrap(),
        ""
    );
}

#[cfg(windows)]
#[test]
fn rejects_rooted_and_drive_relative_windows_paths() {
    for path in [r"C:downloads", r"\downloads"] {
        assert!(
            bind_download_destination_with(Path::new(path), || {
                panic!("ambiguous path needs no cwd")
            })
            .is_err()
        );
    }
}

#[cfg(unix)]
#[test]
fn rejects_non_utf8_destination_or_current_directory() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let bad = OsStr::from_bytes(b"invalid-\xff");
    let cwd = Path::new(env!("CARGO_MANIFEST_DIR"));
    assert!(bind_download_destination_with(Path::new(bad), || Ok(cwd.to_owned())).is_err());
    assert!(
        bind_download_destination_with(Path::new("downloads"), || Ok(cwd.join(bad))).is_err()
    );
}

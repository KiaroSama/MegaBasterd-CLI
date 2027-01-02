//! The persistent destination-lock namespace must never be a payload destination.
#![allow(clippy::unwrap_used)]

use std::{ffi::OsStr, fs, path::Path};

use megabasterd_cli::{
    error::Error,
    platform::secure_files::file_identity,
    transfers::claims::Claim,
};

fn scratch() -> private_tempfile::TempDir {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join(".ci-work/claim-reserved-names");
    fs::create_dir_all(&base).unwrap();
    private_tempfile::tempdir_in(base).unwrap()
}

#[test]
fn reserved_destination_cannot_replace_a_live_claim_sidecar() {
    let scratch = scratch();
    let target = scratch.path().join("payload.bin");
    let first = Claim::acquire(&target, true, |_| Ok(false)).unwrap();
    let sidecar = OsStr::new("payload.bin.mbclaim");
    let identity = file_identity(&first.directory.open_read(sidecar).unwrap()).unwrap();

    for name in ["payload.bin.mbclaim", "payload.bin.MbClAiM"] {
        let destination = scratch.path().join(name);
        for overwrite in [false, true] {
            assert!(matches!(
                Claim::acquire(&destination, overwrite, |_| Ok(false)),
                Err(Error::Invalid(_))
            ));
        }
    }

    assert_eq!(
        file_identity(&first.directory.open_read(sidecar).unwrap()).unwrap(),
        identity
    );
    assert!(matches!(
        Claim::acquire(&target, true, |_| Ok(false)),
        Err(Error::Busy(_))
    ));
    assert_eq!(fs::read_dir(scratch.path()).unwrap().count(), 1);
}

#[test]
fn reservation_suffix_is_rejected_before_creating_directories() {
    let scratch = scratch();
    let parent = scratch.path().join("not-created");
    let destination = parent.join("separate.MBCLAIM");
    assert!(matches!(
        Claim::acquire(&destination, true, |_| Ok(false)),
        Err(Error::Invalid(_))
    ));
    assert!(!parent.exists());

    let ordinary = scratch.path().join("payload.mbclaim.txt");
    let claim = Claim::acquire(&ordinary, true, |_| Ok(false)).unwrap();
    assert_eq!(claim.path, ordinary);
}

#[cfg(unix)]
#[test]
fn reserved_suffix_check_preserves_native_non_utf8_filename_bytes() {
    use std::{ffi::OsString, os::unix::ffi::OsStringExt};

    let scratch = scratch();
    let reserved = scratch
        .path()
        .join(OsString::from_vec(b"\xff.MBCLAIM".to_vec()));
    assert!(matches!(
        Claim::acquire(&reserved, true, |_| Ok(false)),
        Err(Error::Invalid(_))
    ));
    let allowed = scratch
        .path()
        .join(OsString::from_vec(b"\xff.mbclaim.txt".to_vec()));
    let claim = Claim::acquire(&allowed, true, |_| Ok(false)).unwrap();
    assert_eq!(claim.path, allowed);
}

#[cfg(windows)]
#[test]
fn windows_trailing_space_and_dot_aliases_are_reserved() {
    let scratch = scratch();
    for name in ["payload.mbclaim.", "payload.MBCLAIM ", "payload.mbclaim. "] {
        assert!(matches!(
            Claim::acquire(&scratch.path().join(name), true, |_| Ok(false)),
            Err(Error::Invalid(_))
        ));
    }
    assert_eq!(fs::read_dir(scratch.path()).unwrap().count(), 0);
}

#[path = "common/private_tempfile.rs"]
mod private_tempfile;

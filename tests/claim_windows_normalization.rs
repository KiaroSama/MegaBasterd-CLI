//! Claimed payload names must remain distinct under native filename normalization.
use std::{ffi::OsStr, fs, path::Path};

use megabasterd_cli::{error::Result, transfers::claims::Claim};

fn scratch() -> Result<private_tempfile::TempDir> {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join(".ci-work/claim-windows-normalization");
    fs::create_dir_all(&base)?;
    Ok(private_tempfile::tempdir_in(base)?)
}

#[test]
fn ordinary_native_filenames_keep_the_requested_destination() -> Result<()> {
    let scratch = scratch()?;
    for name in ["report.final.txt", "report notes.txt", "نام.bin", "report\u{3000}"] {
        let target = scratch.path().join(name);
        let claim = Claim::acquire(&target, true, |_| Ok(false))?;
        assert_eq!(claim.path, target);
        assert_eq!(claim.name.as_os_str(), OsStr::new(name));
        assert!(!target.exists());
    }
    assert_eq!(fs::read_dir(scratch.path())?.count(), 4);
    Ok(())
}

#[cfg(windows)]
#[test]
fn windows_normalized_payload_names_are_refused_before_creating_a_claim() -> Result<()> {
    use megabasterd_cli::error::Error;

    let scratch = scratch()?;
    let parent = scratch.path().join("not-created");
    for name in ["report.bin.", "report.bin ", "report.bin. "] {
        for overwrite in [false, true] {
            let result = Claim::acquire(&parent.join(name), overwrite, |_| Ok(false));
            assert!(matches!(result, Err(Error::Invalid(_))));
            assert!(!parent.exists());
            let result = Claim::acquire(&scratch.path().join(name), overwrite, |_| Ok(false));
            assert!(matches!(result, Err(Error::Invalid(_))));
        }
    }
    assert_eq!(fs::read_dir(scratch.path())?.count(), 0);
    Ok(())
}

#[cfg(unix)]
#[test]
fn unix_valid_trailing_periods_and_spaces_are_not_rejected() -> Result<()> {
    let scratch = scratch()?;
    for name in ["report.bin.", "report.bin ", "report.bin. "] {
        let target = scratch.path().join(name);
        let claim = Claim::acquire(&target, true, |_| Ok(false))?;
        assert_eq!(claim.name.as_os_str(), OsStr::new(name));
        assert_eq!(claim.path, target);
    }
    assert_eq!(fs::read_dir(scratch.path())?.count(), 3);
    Ok(())
}

#[path = "common/private_tempfile.rs"]
mod private_tempfile;

// SPDX-License-Identifier: GPL-3.0-or-later
use std::path::{Path, PathBuf};

use super::{queued_download_destination_with, watch_download_destination_with};
use crate::error::{Error, Result};

fn utf8(path: &Path) -> Result<&str> {
    path.to_str()
        .ok_or_else(|| Error::invalid("Synthetic path must be UTF-8"))
}

#[cfg(windows)]
fn fixture_cwd() -> PathBuf {
    PathBuf::from(r"C:\synthetic\admission")
}

#[cfg(not(windows))]
fn fixture_cwd() -> PathBuf {
    PathBuf::from("/synthetic/admission")
}

#[test]
fn lexical_destination_preserves_path_components() -> Result<()> {
    let cwd = fixture_cwd();
    let relative = Path::new("missing").join("..").join("downloads");
    let expected = cwd.join(&relative);
    let saved = queued_download_destination_with(&relative, || Ok(cwd.clone()))?;
    assert_eq!(saved, utf8(&expected)?);
    assert!(Path::new(&saved).is_absolute());

    let absolute = cwd.join("already").join("..").join("selected");
    assert_eq!(
        queued_download_destination_with(&absolute, || panic!("absolute needs no cwd"))?,
        utf8(&absolute)?
    );
    assert_eq!(
        queued_download_destination_with(Path::new(""), || panic!("empty needs no cwd"))?,
        ""
    );
    Ok(())
}

#[test]
fn watch_snapshots_explicit_or_configured_nonempty_output() -> Result<()> {
    let cwd = fixture_cwd();
    let explicit = Path::new("explicit");
    assert_eq!(
        watch_download_destination_with(Some(explicit), "configured", || Ok(cwd.clone()))?,
        utf8(&cwd.join(explicit))?
    );
    assert_eq!(
        watch_download_destination_with(None, "configured", || Ok(cwd.clone()))?,
        utf8(&cwd.join("configured"))?
    );
    assert_eq!(
        watch_download_destination_with(None, "", || panic!("empty needs no cwd"))?,
        ""
    );
    assert_eq!(
        watch_download_destination_with(Some(Path::new("")), "configured", || {
            panic!("explicit empty needs no cwd")
        })?,
        ""
    );
    Ok(())
}

#[cfg(windows)]
#[test]
fn refuses_ambiguous_windows_destinations() {
    for path in [r"C:downloads", r"\downloads"] {
        assert!(
            queued_download_destination_with(Path::new(path), || {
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
    let cwd = fixture_cwd();
    assert!(queued_download_destination_with(Path::new(bad), || Ok(cwd.clone())).is_err());
    assert!(
        queued_download_destination_with(Path::new("downloads"), || Ok(cwd.join(bad))).is_err()
    );
}

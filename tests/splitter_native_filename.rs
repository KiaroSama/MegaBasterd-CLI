// SPDX-License-Identifier: GPL-3.0-or-later
//! The split and merge commands must round-trip native filenames without lossy conversion.

use megabasterd_cli::{
    error::{Error, Result},
    services::splitter::{merge_parts, split_file},
};
use sha1::{Digest, Sha1};
use std::{
    ffi::{OsStr, OsString},
    fs,
};

fn append(name: &OsStr, suffix: &str) -> OsString {
    let mut name = name.to_owned();
    name.push(suffix);
    name
}

fn round_trip(name: &OsStr) -> Result<()> {
    let directory = private_tempfile::tempdir()?;
    let source = directory.path().join(name);
    let parts_dir = directory.path().join("parts");
    let bytes: Vec<u8> = (0..=255u8).cycle().take(1024 * 1024 + 1).collect();
    fs::write(&source, &bytes)?;
    let split = split_file(&source, 1, Some(&parts_dir), false, None)?;
    let first = parts_dir.join(append(name, ".part1-2"));
    let second = parts_dir.join(append(name, ".part2-2"));
    let digest = hex::encode(Sha1::digest(&bytes));
    assert_eq!(split.parts, [first.clone(), second.clone()]);
    assert_eq!(split.total_bytes, bytes.len() as u64);
    assert_eq!(split.sha1, digest);
    assert_eq!(
        fs::read_to_string(parts_dir.join(append(name, ".sha1")))?,
        format!("{digest}\n")
    );
    let default_output = parts_dir.join(name);
    assert_eq!(
        merge_parts(&first, None, true, false, false, None)?,
        default_output
    );
    assert_eq!(fs::read(&default_output)?, bytes);
    let explicit_output = directory.path().join("merged.bin");
    // The existing Unicode-decimal selector grammar reconstructs the actual
    // ASCII-numbered siblings even when the selector's digits are non-ASCII.
    let unicode_selector = parts_dir.join(append(name, ".part٢-٢"));
    assert_eq!(
        merge_parts(&unicode_selector, Some(&explicit_output), true, false, false, None)?,
        explicit_output
    );
    assert_eq!(fs::read(&explicit_output)?, bytes);
    assert_eq!(fs::read(&source)?, bytes);
    assert!(first.is_file() && second.is_file());
    Ok(())
}

#[test]
fn native_split_basename_keeps_unicode_and_internal_part_extension() -> Result<()> {
    round_trip(OsStr::new(".نمونه.part.archive.bin"))
}

#[cfg(unix)]
#[test]
fn native_split_basename_round_trips_non_utf8() -> Result<()> {
    use std::os::unix::ffi::OsStringExt;

    let name = OsString::from_vec(b"fixture-\xff.part.archive.bin".to_vec());
    assert!(name.to_str().is_none());
    round_trip(&name)
}

#[test]
fn final_part_suffix_preserves_hidden_and_dot_stem_selectors() -> Result<()> {
    for base in [".hidden", "name.part.inner", "."] {
        let directory = private_tempfile::tempdir()?;
        let part = directory.path().join(format!("{base}.part1-1"));
        let checksum = directory.path().join(format!("{base}.sha1"));
        let payload = b"one synthetic part";
        fs::write(&part, payload)?;
        fs::write(checksum, format!("{}\n", hex::encode(Sha1::digest(payload))))?;
        let output = directory.path().join("merged");
        assert_eq!(
            merge_parts(&part, Some(&output), true, false, false, None)?,
            output
        );
        assert_eq!(fs::read(output)?, payload);
    }
    #[cfg(unix)]
    round_trip(OsStr::new("name."))?;
    Ok(())
}

#[test]
fn invalid_final_part_suffix_is_refused_without_creating_output() -> Result<()> {
    let directory = private_tempfile::tempdir()?;
    let output = directory.path().join("not-created.bin");
    let invalid_names = [
        ".part1-1",
        "fixture.part",
        "fixture.part1-2.extra",
        "fixture.part1-1.bak",
        "fixture.part1-2.partx-2",
        "fixture.part0-2",
        "fixture.part3-2",
        "fixture.part1-0",
        "fixture.part1-10001",
    ];
    for name in invalid_names {
        let result = merge_parts(
            &directory.path().join(name),
            Some(&output),
            true,
            false,
            false,
            None,
        );
        assert!(matches!(result, Err(Error::Invalid(_))), "{name}");
        assert!(!output.exists());
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;

        let name = OsString::from_vec(b"fixture.part1-\xff".to_vec());
        assert!(matches!(
            merge_parts(
                &directory.path().join(name),
                Some(&output),
                true,
                false,
                false,
                None,
            ),
            Err(Error::Invalid(_))
        ));
        assert!(!output.exists());
    }
    Ok(())
}

#[path = "common/private_tempfile.rs"]
mod private_tempfile;

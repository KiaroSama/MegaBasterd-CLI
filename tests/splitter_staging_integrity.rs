//! Split readback uses actual staged files, with no external storage or MEGA account.
use megabasterd_cli::{
    error::{Error, Result},
    services::splitter::split_file,
};
use std::{fs, io::Write, path::Path};

fn stages(directory: &Path) -> Result<Vec<std::path::PathBuf>> {
    let mut found = Vec::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        if entry.file_name().to_string_lossy().ends_with(".tmp") {
            found.push(entry.path());
        }
    }
    Ok(found)
}

fn stage_in(directory: &Path) -> Result<std::path::PathBuf> {
    let mut found = stages(directory)?;
    assert_eq!(found.len(), 1, "expected exactly one active stage");
    found
        .pop()
        .ok_or_else(|| Error::invalid("Expected active split stage"))
}

#[test]
fn changed_split_stage_cannot_replace_previous_part_or_checksum() -> Result<()> {
    let directory = private_tempfile::tempdir()?;
    let source = directory.path().join("source");
    fs::write(&source, b"known input")?;
    let target = directory.path().join("source.part1-1");
    let checksum = directory.path().join("source.sha1");
    fs::write(&target, b"previous part")?;
    fs::write(&checksum, b"previous checksum")?;
    let mut changed = false;
    let mut mutate = |done, total| {
        assert_eq!(done, total);
        fs::OpenOptions::new()
            .write(true)
            .open(stage_in(directory.path())?)?
            .write_all(b"X")?;
        changed = true;
        Ok(())
    };
    assert!(matches!(
        split_file(&source, 1, None, true, Some(&mut mutate)),
        Err(Error::Integrity(message)) if message.contains("Split staging output SHA-1 mismatch")
    ));
    assert!(changed);
    assert_eq!(fs::read(&source)?, b"known input");
    assert_eq!(fs::read(&target)?, b"previous part");
    assert_eq!(fs::read(&checksum)?, b"previous checksum");
    assert!(stages(directory.path())?.is_empty());
    Ok(())
}

#[test]
fn later_changed_split_stage_preserves_only_completed_verified_parts() -> Result<()> {
    let directory = private_tempfile::tempdir()?;
    let source = directory.path().join("source");
    let mut bytes = vec![b'A'; 1024 * 1024];
    bytes.extend_from_slice(b"tail");
    fs::write(&source, &bytes)?;
    let mut changed = false;
    let mut mutate = |done, total| {
        if done == total {
            fs::OpenOptions::new()
                .write(true)
                .open(stage_in(directory.path())?)?
                .write_all(b"X")?;
            changed = true;
        }
        Ok(())
    };
    assert!(matches!(
        split_file(&source, 1, None, false, Some(&mut mutate)),
        Err(Error::Integrity(message)) if message.contains("Split staging output SHA-1 mismatch")
    ));
    assert!(changed);
    assert_eq!(
        fs::read(directory.path().join("source.part1-2"))?,
        bytes[..1024 * 1024]
    );
    assert!(!directory.path().join("source.part2-2").exists());
    assert!(!directory.path().join("source.sha1").exists());
    assert_eq!(fs::read(&source)?, bytes);
    assert!(stages(directory.path())?.is_empty());
    Ok(())
}

#[path = "common/private_tempfile.rs"]
mod private_tempfile;

use megabasterd_cli::{
    error::{Error, Result},
    services::splitter::merge_parts,
};
use sha1::{Digest, Sha1};
use std::{fs, path::Path};

#[path = "common/private_tempfile.rs"]
mod private_tempfile;

fn scratch() -> Result<private_tempfile::TempDir> {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join(".ci-work/empty-merge");
    fs::create_dir_all(&base)?;
    Ok(private_tempfile::tempdir_in(base)?)
}

#[test]
fn empty_merge_checks_cancellation_before_staging_or_deleting_parts() -> Result<()> {
    let directory = scratch()?;
    let part = directory.path().join("empty.part1-1");
    let checksum = directory.path().join("empty.sha1");
    let target = directory.path().join("output");
    let digest = format!("{}\n", hex::encode(Sha1::digest(b"")));
    fs::write(&part, b"")?;
    fs::write(&checksum, &digest)?;
    fs::write(&target, b"precious")?;

    let mut observed = Vec::new();
    let mut cancel = |done, total| {
        observed.push((done, total));
        Err(Error::Canceled)
    };
    assert!(matches!(
        merge_parts(&part, Some(&target), true, true, true, Some(&mut cancel)),
        Err(Error::Canceled)
    ));
    assert_eq!(observed, [(0, 0)]);
    assert_eq!(fs::read(&target)?, b"precious");
    assert!(fs::read(&part)?.is_empty());
    assert_eq!(fs::read_to_string(&checksum)?, digest);
    assert_eq!(fs::read_dir(directory.path())?.count(), 3);
    Ok(())
}

#[test]
fn successful_empty_merge_and_nonempty_progress_keep_their_results() -> Result<()> {
    let directory = scratch()?;
    for bytes in [b"".as_slice(), b"payload".as_slice()] {
        let part = directory.path().join("data.part1-1");
        let checksum = directory.path().join("data.sha1");
        let target = directory.path().join("output");
        let digest = format!("{}\n", hex::encode(Sha1::digest(bytes)));
        fs::write(&part, bytes)?;
        fs::write(&checksum, &digest)?;
        let mut observed = Vec::new();
        let mut report = |done, total| {
            observed.push((done, total));
            Ok(())
        };
        assert_eq!(
            merge_parts(&part, Some(&target), true, false, true, Some(&mut report))?,
            target
        );
        assert_eq!(observed, [(bytes.len() as u64, bytes.len() as u64)]);
        assert_eq!(fs::read(&target)?, bytes);
        assert_eq!(fs::read(&part)?, bytes);
        assert_eq!(fs::read_to_string(&checksum)?, digest);
        // Released claims remain named by design; no temporary output may remain.
        for entry in fs::read_dir(directory.path())? {
            assert!(!entry?.file_name().to_string_lossy().ends_with(".tmp"));
        }
    }
    Ok(())
}

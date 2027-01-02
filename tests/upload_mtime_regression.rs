//! Upload identities preserve valid timestamps on either side of the Unix epoch.

use std::{
    ffi::OsStr,
    fs::FileTimes,
    io::Write,
    path::Path,
    time::{Duration, UNIX_EPOCH},
};

use megabasterd_cli::{
    error::Result,
    platform::secure_files::{OutputDirectory, file_identity},
    transfers::{control::Control, upload::source_hash},
};
use sha2::{Digest, Sha256};

#[test]
fn held_upload_source_accepts_preepoch_mtime_without_changing_other_identities() -> Result<()> {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join(".ci-work/upload-mtime-regression");
    std::fs::create_dir_all(&base)?;
    let scratch = private_tempfile::tempdir_in(base)?;
    let directory = OutputDirectory::open(scratch.path())?;
    let mut file = directory.open_file(OsStr::new("source.bin"), true)?;
    let bytes = b"synthetic archived file";
    file.write_all(bytes)?;
    file.sync_all()?;
    let control = Control::new();
    let object = file_identity(&file)?;
    let digest = hex::encode(Sha256::digest(bytes));
    let second = Duration::from_secs(1);
    let mut identities = Vec::new();

    for (modified, timestamp) in [
        (UNIX_EPOCH - second, "-1000000000"),
        (UNIX_EPOCH, "0"),
        (UNIX_EPOCH + second, "1000000000"),
    ] {
        file.set_times(FileTimes::new().set_modified(modified))?;
        assert_eq!(file.metadata()?.modified()?, modified);
        let identity = source_hash(&mut file, &control)?;
        assert_eq!(
            identity,
            format!("{object}:{}:{timestamp}:{digest}", bytes.len())
        );
        assert_eq!(source_hash(&mut file, &control)?, identity);
        assert!(!identities.contains(&identity));
        identities.push(identity);
    }

    Ok(())
}

#[path = "common/private_tempfile.rs"]
mod private_tempfile;

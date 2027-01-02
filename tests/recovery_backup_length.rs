//! Recovery only adopts an existing backup after matching its exact bytes.
use megabasterd_cli::{
    platform::secure_files::PrivateDirectory,
    storage::files::{MAX_STORE_BYTES, Store},
};
use sha2::{Digest, Sha256};
use std::{
    ffi::{OsStr, OsString},
    fs,
    io::{Read, Write},
    path::Path,
};

#[test]
fn private_backup_lengths_do_not_block_recovery() -> megabasterd_cli::error::Result<()> {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join(".ci-work/recovery-backup-length");
    fs::create_dir_all(&base)?;
    let scratch = private_tempfile::tempdir_in(base)?;
    let original = b"{ corrupt queue bytes";
    let occupied_name = format!(
        "queue.json.corrupt-{}",
        hex::encode(Sha256::digest(original))
    );
    let alternative_name = OsString::from(format!("{occupied_name}-1"));

    // The oversized occupant uses only a small written prefix; never read its full contents.
    for (case, length) in [
        ("oversized", MAX_STORE_BYTES + 1),
        ("smaller", 4),
        ("same-length-mismatch", original.len() as u64),
    ] {
        let root = scratch.path().join(case);
        let path = root.join("queue.json");
        let locked = Store::new(&path).lock()?;
        locked.write_bytes(original)?;
        let directory = PrivateDirectory::open(&root)?;
        {
            let mut occupied = directory.open_private(OsStr::new(&occupied_name), true)?;
            occupied.write_all(b"busy")?;
            occupied.set_len(length)?;
            occupied.sync_all()?;
        }

        assert_eq!(locked.preserve()?, alternative_name);
        assert_eq!(fs::read(root.join(&alternative_name))?, original);
        assert_eq!(locked.preserve()?, alternative_name);
        assert!(
            locked
                .bytes()?
                .is_some_and(|bytes| bytes.as_slice() == original)
        );
        assert_eq!(fs::read(&path)?, original);

        let mut occupied = directory.open_private(OsStr::new(&occupied_name), false)?;
        assert_eq!(occupied.metadata()?.len(), length);
        let mut prefix = [0; 4];
        occupied.read_exact(&mut prefix)?;
        assert_eq!(&prefix, b"busy");
        assert!(!root.join(format!("{occupied_name}-2")).exists());
    }
    Ok(())
}

#[path = "common/private_tempfile.rs"]
mod private_tempfile;

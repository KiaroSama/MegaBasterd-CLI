use super::{MAX_IMPORT_BYTES, import_bytes, import_text, read_import_file};
use crate::error::{Error, Result};
use std::{fs, path::Path};

#[test]
fn import_input_admits_exact_bound_and_strict_utf8() -> Result<()> {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join(".ci-work/account-import-input");
    fs::create_dir_all(&base)?;
    let scratch = crate::test_support::tempdir_in(base)?;
    let path = scratch.path().join("synthetic.txt");
    fs::write(&path, b"")?;
    assert!(import_text(&import_bytes(&path)?)?.is_empty());
    let fixture = vec![b'x'; MAX_IMPORT_BYTES as usize];
    fs::write(&path, &fixture)?;
    let bytes = import_bytes(&path)?;
    assert_eq!(import_text(&bytes)?.as_bytes(), fixture.as_slice());
    fs::write(&path, [0xff])?;
    assert!(matches!(
        import_text(&import_bytes(&path)?),
        Err(Error::Invalid(_))
    ));
    Ok(())
}

#[test]
fn import_input_refuses_oversized_held_regular_file_before_parsing() -> Result<()> {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join(".ci-work/account-import-input");
    fs::create_dir_all(&base)?;
    let scratch = crate::test_support::tempdir_in(base)?;
    let path = scratch.path().join("synthetic.txt");
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)?;
    file.set_len(MAX_IMPORT_BYTES)?;
    assert_eq!(file.metadata()?.len(), MAX_IMPORT_BYTES);
    file.set_len(MAX_IMPORT_BYTES + 1)?;
    for result in [read_import_file(&file), import_bytes(&path)] {
        assert!(matches!(
            result,
            Err(Error::Invalid(message)) if message == "Account file exceeds the 4 MiB import limit"
        ));
    }
    assert!(matches!(
        import_bytes(scratch.path()),
        Err(Error::Invalid(_))
    ));
    Ok(())
}

#[cfg(unix)]
#[test]
fn import_input_retains_selected_regular_symlink_compatibility() -> Result<()> {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join(".ci-work/account-import-input");
    fs::create_dir_all(&base)?;
    let scratch = crate::test_support::tempdir_in(base)?;
    let target = scratch.path().join("regular.txt");
    let alias = scratch.path().join("selected.txt");
    fs::write(&target, b"synthetic fixture")?;
    std::os::unix::fs::symlink(&target, &alias)?;
    assert_eq!(import_text(&import_bytes(&alias)?)?, "synthetic fixture");
    Ok(())
}

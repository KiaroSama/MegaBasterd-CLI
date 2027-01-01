use super::open_private_export;
use std::fs;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, PermissionsExt, symlink};
use std::path::Path;

fn write_fixture(path: &Path, mode: u32) {
    fs::write(path, b"previous inert bytes").unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn private_export_refuses_existing_without_force_and_preserves_permissions() {
    let dir = tempfile::tempdir().unwrap();
    let fresh = dir.path().join("fresh");
    {
        let mut file = open_private_export(&fresh, false).unwrap();
        file.write_all(b"first inert bytes").unwrap();
    }
    let mode = fs::metadata(&fresh).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode & 0o077, 0);
    assert!(open_private_export(&fresh, false).is_err());
    assert_eq!(fs::read(&fresh).unwrap(), b"first inert bytes");

    fs::set_permissions(&fresh, fs::Permissions::from_mode(0o600)).unwrap();
    {
        let mut file = open_private_export(&fresh, true).unwrap();
        file.write_all(b"new").unwrap();
    }
    assert_eq!(fs::read(&fresh).unwrap(), b"new");
    assert_eq!(
        fs::metadata(&fresh).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let forced_new = dir.path().join("forced-new");
    open_private_export(&forced_new, true).unwrap();
    assert_eq!(
        fs::metadata(&forced_new).unwrap().permissions().mode() & 0o077,
        0
    );
}

#[test]
fn private_export_rejects_unsafe_existing_objects_without_truncation() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    write_fixture(&public, 0o644);
    assert!(open_private_export(&public, true).is_err());
    assert_eq!(fs::read(&public).unwrap(), b"previous inert bytes");
    assert_eq!(
        fs::metadata(&public).unwrap().permissions().mode() & 0o777,
        0o644
    );

    let original = dir.path().join("original");
    write_fixture(&original, 0o600);
    let alias = dir.path().join("alias");
    symlink(&original, &alias).unwrap();
    assert!(open_private_export(&alias, true).is_err());
    assert!(open_private_export(&alias, false).is_err());
    assert_eq!(fs::read(&original).unwrap(), b"previous inert bytes");
    assert!(
        fs::symlink_metadata(&alias)
            .unwrap()
            .file_type()
            .is_symlink()
    );

    let hard = dir.path().join("hard");
    fs::hard_link(&original, &hard).unwrap();
    assert!(open_private_export(&original, true).is_err());
    assert!(open_private_export(&hard, true).is_err());
    assert_eq!(fs::read(&original).unwrap(), b"previous inert bytes");
    assert_eq!(fs::read(&hard).unwrap(), b"previous inert bytes");

    let fifo = dir.path().join("fifo");
    let c_name = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: c_name is a valid, NUL-terminated path to our disposable fixture.
    assert_eq!(unsafe { libc::mkfifo(c_name.as_ptr(), 0o600) }, 0);
    assert!(open_private_export(&fifo, true).is_err());
    assert!(fs::symlink_metadata(&fifo).unwrap().file_type().is_fifo());
    assert!(open_private_export(dir.path(), true).is_err());
}

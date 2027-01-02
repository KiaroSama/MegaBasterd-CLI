#[path = "common/private_tempfile.rs"]
mod private_tempfile;

use megabasterd_cli::error::Result;
use megabasterd_cli::platform::secure_files::PrivateDirectory;
use megabasterd_cli::services::hooks::upload_log;
use std::ffi::OsStr;
use std::io::Write;

#[test]
fn upload_log_separates_a_new_record_from_any_existing_tail() -> Result<()> {
    let work = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".ci-work");
    std::fs::create_dir_all(&work)?;
    let record = serde_json::json!({"event": "result", "status": "success"});
    let next = serde_json::json!({"event": "result", "status": "complete"});
    type Case = (&'static str, Option<&'static [u8]>, &'static [u8]);
    let cases: &[Case] = &[
        ("absent", None, b""),
        ("empty", Some(b""), b""),
        ("lf", Some(b"{\"previous\":true}\n"), b""),
        ("crlf", Some(b"{\"previous\":true}\r\n"), b""),
        ("missing_lf", Some(b"{\"previous\":true}"), b"\n"),
        ("interrupted", Some(b"{\"previous\":"), b"\n"),
    ];
    for (label, prior, separator) in cases {
        let root = private_tempfile::tempdir_in(&work)?;
        let path = root.path().join("uploads.jsonl");
        if let Some(bytes) = prior {
            let directory = PrivateDirectory::open(root.path())?;
            let mut file = directory.open_private(OsStr::new("uploads.jsonl"), true)?;
            file.write_all(bytes)?;
            file.sync_data()?;
        }
        upload_log(&path, &record)?;
        let mut expected = prior.unwrap_or_default().to_vec();
        expected.extend_from_slice(separator);
        serde_json::to_writer(&mut expected, &record)?;
        expected.push(b'\n');
        assert_eq!(std::fs::read(&path)?, expected, "{label}");

        upload_log(&path, &next)?;
        serde_json::to_writer(&mut expected, &next)?;
        expected.push(b'\n');
        let actual = std::fs::read(&path)?;
        assert_eq!(actual, expected, "{label}");
        let records: Vec<_> = actual[..actual.len() - 1].split(|&byte| byte == b'\n').collect();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(records[records.len() - 2])?,
            record,
            "{label}"
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(records[records.len() - 1])?,
            next,
            "{label}"
        );
    }
    Ok(())
}

#![allow(clippy::unwrap_used)]

use std::io::{self, Write};
use std::sync::{Arc, Mutex};

use megabasterd_cli::terminal::{
    logging::Logger,
    output::Output,
    redaction::{sanitize, text},
};
use serde_json::json;

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);
impl Capture {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}
impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut output = self.0.lock().unwrap();
        if bytes.len() > 32_768usize.saturating_sub(output.len()) {
            return Err(io::Error::other(
                "Logging fixture output exceeded its bound",
            ));
        }
        output.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn scratch() -> private_tempfile::TempDir {
    let base =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(".ci-work/escaped-quote-regression");
    std::fs::create_dir_all(&base).unwrap();
    private_tempfile::tempdir_in(base).unwrap()
}

#[path = "common/private_tempfile.rs"]
mod private_tempfile;

#[test]
fn escaped_quoted_secret_is_masked_in_console_machine_record_and_private_log() {
    let scratch = scratch();
    let logs = scratch.path().join("private");
    let logger = Arc::new(Logger::configured(&logs, 0, 0).unwrap());
    let path = logs.join(logger.name());
    let stdout = Capture::default();
    let stderr = Capture::default();
    let output = Output::with_writers(true, false, stdout.clone(), stderr.clone());
    output.attach_logger(logger.clone()).unwrap();

    let error = megabasterd_cli::error::Error::invalid(
        r#"Invalid option --share-password "PREFIX\"SENTINEL_ESCAPED tail" -o out"#,
    );
    output.error(&error).unwrap();
    logger.finish(error.exit_code()).unwrap();

    let machine: serde_json::Value = serde_json::from_str(&stdout.text()).unwrap();
    let console = stderr.text();
    let written = std::fs::read_to_string(path).unwrap();
    let expected = "Invalid option --share-password <redacted> -o out";
    for surface in [machine["error"].as_str().unwrap(), &console, &written] {
        assert!(surface.contains(expected));
        assert!(!surface.contains("SENTINEL_ESCAPED"));
        assert!(!surface.contains("PREFIX"));
    }
}

#[test]
fn escaped_quotes_do_not_expose_tails_of_synthetic_secrets() {
    use megabasterd_cli::terminal::redaction::log_text;

    for (input, expected) in [
        (
            r#"password: "PREFIX\"SENTINEL tail" retrying"#,
            "password: <redacted> retrying",
        ),
        (
            r#"download L --share-password="PREFIX\"SENTINEL tail" -o out"#,
            "download L --share-password=<redacted> -o out",
        ),
        (
            r"download L --elc-api-key 'PREFIX\'SENTINEL tail' -o out",
            "download L --elc-api-key <redacted> -o out",
        ),
        (
            r#"password: "C:\\SENTINEL" retrying"#,
            "password: <redacted> retrying",
        ),
    ] {
        assert_eq!(text(input), expected);
        assert_eq!(log_text(input), expected);
        for public_links in [false, true] {
            assert_eq!(
                sanitize(&json!({"message": input}), public_links)["message"],
                expected
            );
        }
        assert_eq!(text(expected), expected);
        assert_eq!(log_text(expected), expected);
    }
}

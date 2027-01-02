//! A one-byte acknowledgement is not a completion token or registration receipt.

use std::{error::Error as StdError, path::Path};

use megabasterd_cli::{
    error::Error,
    protocol::uploads::{completion_token, registration_request, validate_token},
    storage::{
        files::{STORE_VERSION, Store},
        transfer_state::{States, TransferState},
    },
};
use serde_json::json;

type TestResult = Result<(), Box<dyn StdError>>;

#[test]
fn exact_zero_acknowledges_only_a_nonfinal_chunk() -> TestResult {
    for acknowledgement in [&b"0"[..], &b""[..]] {
        assert_eq!(completion_token(acknowledgement, false)?, None);
        assert!(matches!(
            completion_token(acknowledgement, true),
            Err(Error::Protocol(_))
        ));
    }
    for token in ["A", "00", "VALID_123"] {
        assert!(validate_token(token).is_ok());
        assert_eq!(
            completion_token(token.as_bytes(), true)?.as_deref(),
            Some(token)
        );
        assert!(completion_token(token.as_bytes(), false).is_err());
    }
    for invalid in [&b"0\n"[..], &b" 0"[..], &b"\xff"[..]] {
        for final_chunk in [false, true] {
            assert!(matches!(
                completion_token(invalid, final_chunk),
                Err(Error::Protocol(_))
            ));
        }
    }
    assert!(matches!(
        completion_token(b"-17", false),
        Err(Error::Protocol(_))
    ));
    assert!(matches!(
        completion_token(b"-17", true),
        Err(Error::Mega { code: -17, .. })
    ));
    assert!(completion_token(&[b'A'; 4096], true).is_ok());
    assert!(completion_token(&[b'A'; 4097], true).is_err());
    Ok(())
}

#[test]
fn zero_cannot_authorize_registration_or_replace_a_saved_receipt() -> TestResult {
    assert!(matches!(validate_token("0"), Err(Error::Protocol(_))));
    assert!(matches!(
        registration_request("ROOTHNDL", "file.bin", "0", &[1; 16], &[2; 32], &[3; 16]),
        Err(Error::Protocol(_))
    ));

    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join(".ci-work/upload-acknowledgement");
    std::fs::create_dir_all(&base)?;
    let scratch = private_tempfile::tempdir_in(base)?;
    let path = scratch.path().join("private/upload.json");
    let states = States::new(&path);
    let valid = TransferState::new("upload", "fixture", &path, 0, &[1; 16])?;
    let mut invalid = valid.clone();
    invalid.completion_token = Some("0".into());
    invalid.registration_started = true;
    let original = serde_json::to_vec(&json!({"version":STORE_VERSION,"data":invalid}))?;
    // Recreate a synthetic legacy receipt without ever issuing a remote request.
    Store::new(&path).lock()?.write_bytes(&original)?;
    assert!(matches!(states.load(), Err(Error::Corrupt(_))));
    assert!(matches!(states.save(&valid), Err(Error::Corrupt(_))));
    assert!(matches!(states.clear(), Err(Error::Corrupt(_))));
    assert_eq!(std::fs::read(&path)?, original);
    Ok(())
}

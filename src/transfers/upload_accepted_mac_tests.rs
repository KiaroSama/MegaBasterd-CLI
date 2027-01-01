//! Verify the accepted upload chunk MACs against a disposable held source.
#![allow(clippy::unwrap_used)]

use std::io::Write;

use super::*;

fn fixture_file() -> (crate::test_support::TempDir, File) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join(".ci-work/upload-accepted-mac");
    std::fs::create_dir_all(&root).unwrap();
    let scratch = crate::test_support::tempdir_in(root).unwrap();
    let file = File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .open(scratch.path().join("source"))
        .unwrap();
    (scratch, file)
}

fn material() -> [u8; 24] {
    std::array::from_fn(|i| if i < 16 { i as u8 } else { (i - 16) as u8 })
}

fn state(size: u64, material: &[u8; 24]) -> TransferState {
    TransferState::new("upload", "fixture", Path::new("fixture"), size, &material[..16]).unwrap()
}

#[test]
fn restored_source_identity_cannot_hide_different_accepted_plaintext() {
    let material = material();
    let control = Control::new();
    let (_scratch, mut file) = fixture_file();
    file.write_all(b"AAAA").unwrap();
    let identity = source_hash(&mut file, &control).unwrap();
    let mut state = state(4, &material);

    // A worker saw transient BBBB bytes, while the source currently contains
    // exactly the original bytes. No timestamps need to be manipulated.
    let accepted = chunks::chunk_mac(b"BBBB", &material[..16], &material[16..]).unwrap();
    assert_eq!(hex::encode(accepted), "63e6df4f7424bbc2418cfb91705acf22");
    state.completed.insert(0, accepted);
    assert_eq!(source_hash(&mut file, &control).unwrap(), identity);
    assert!(matches!(
        verify_accepted_macs(&mut file, 4, &material, &state, &control),
        Err(Error::Integrity(_))
    ));

    let correct = chunks::chunk_mac(b"AAAA", &material[..16], &material[16..]).unwrap();
    assert_eq!(hex::encode(correct), "d1e9907bc9364d8081333c645c388edb");
    state.completed.insert(0, correct);
    verify_accepted_macs(&mut file, 4, &material, &state, &control).unwrap();
}

#[test]
fn all_chunks_must_match_and_missing_or_truncated_sources_fail_integrity() {
    let material = material();
    let control = Control::new();
    let (_scratch, mut file) = fixture_file();
    let first = vec![0x41; 128 * 1024];
    file.write_all(&first).unwrap();
    file.write_all(b"last").unwrap();
    let size = first.len() as u64 + 4;
    let mut state = state(size, &material);
    state.completed.insert(
        0,
        chunks::chunk_mac(&first, &material[..16], &material[16..]).unwrap(),
    );
    assert!(matches!(
        verify_accepted_macs(&mut file, size, &material, &state, &control),
        Err(Error::Integrity(_))
    ));
    state.completed.insert(
        1,
        chunks::chunk_mac(b"lost", &material[..16], &material[16..]).unwrap(),
    );
    assert!(matches!(
        verify_accepted_macs(&mut file, size, &material, &state, &control),
        Err(Error::Integrity(_))
    ));
    state.completed.insert(
        1,
        chunks::chunk_mac(b"last", &material[..16], &material[16..]).unwrap(),
    );
    verify_accepted_macs(&mut file, size, &material, &state, &control).unwrap();
    file.set_len(size - 1).unwrap();
    assert!(matches!(
        verify_accepted_macs(&mut file, size, &material, &state, &control),
        Err(Error::Integrity(_))
    ));
}

#[test]
fn empty_upload_records_no_chunks_and_cancellation_remains_typed() {
    let material = material();
    let control = Control::new();
    let (_scratch, mut file) = fixture_file();
    let state = state(0, &material);
    verify_accepted_macs(&mut file, 0, &material, &state, &control).unwrap();
    control.cancel();
    assert!(matches!(
        verify_accepted_macs(&mut file, 0, &material, &state, &control),
        Err(Error::Canceled)
    ));
}

//! Exact planned output collisions cannot destroy an earlier result in an overwrite batch.
#![allow(clippy::unwrap_used)]

use std::io::Write;
use std::path::{Path, PathBuf};

use megabasterd_cli::{
    error::Error,
    protocol::nodes::{Node, Tree},
    transfers::{claims::Claim, folders::validate_overwrite_destinations, planner},
};
use serde_json::json;

fn node(handle: &str, parent: &str, kind: u8, name: &str) -> Node {
    Node {
        handle: handle.into(),
        parent: parent.into(),
        node_type: kind,
        size: 17,
        timestamp: 0,
        name: name.into(),
        raw_key: None,
        attrs: json!({"n":name}),
        encrypted_attrs: None,
    }
}

fn scratch() -> private_tempfile::TempDir {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join(".ci-work/overwrite-collisions");
    std::fs::create_dir_all(&base).unwrap();
    private_tempfile::tempdir_in(base).unwrap()
}

fn publish(destination: &Path, overwrite: bool, bytes: &[u8]) -> PathBuf {
    let claim = Claim::acquire(destination, overwrite, |_| Ok(false)).unwrap();
    let stage = claim.temporary_name().unwrap();
    let mut file = claim.directory.open_file(&stage, true).unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
    drop(file);
    claim.publish(&stage, overwrite).unwrap();
    claim.directory.sync().unwrap();
    claim.path.clone()
}

#[test]
fn distinct_remote_names_collapse_to_one_path_and_overwrite_is_refused_before_publication() {
    let scratch = scratch();
    let tree = Tree::new(vec![
        node("root", "", 1, "Show"),
        node("first", "root", 0, "a:b.bin"),
        node("second", "root", 0, "a?b.bin"),
    ])
    .unwrap();
    let jobs = planner::plan(&tree, None).unwrap();
    assert_eq!(jobs.len(), 2);
    assert_ne!(jobs[0].node.handle, jobs[1].node.handle);
    let destinations: Vec<_> = jobs
        .iter()
        .map(|job| scratch.path().join(&job.relative))
        .collect();
    assert_eq!(destinations[0], destinations[1]);
    let error = validate_overwrite_destinations(true, destinations.iter().map(PathBuf::as_path))
        .unwrap_err();
    assert!(matches!(&error, Error::Invalid(_)));
    assert!(error.to_string().contains("duplicate output destinations"));
    assert!(std::fs::read_dir(scratch.path()).unwrap().next().is_none());

    // Omitting overwrite preserves both results through normal claim naming.
    validate_overwrite_destinations(false, destinations.iter().map(PathBuf::as_path)).unwrap();
    let first = publish(&destinations[0], false, b"first");
    let second = publish(&destinations[1], false, b"second");
    assert_ne!(first, second);
    assert_eq!(std::fs::read(first).unwrap(), b"first");
    assert_eq!(std::fs::read(second).unwrap(), b"second");
}

#[test]
fn overwrite_remains_available_for_unique_planned_destinations_and_existing_files() {
    let scratch = scratch();
    let existing = scratch.path().join("existing.bin");
    let unique = scratch.path().join("unique.bin");
    std::fs::write(&existing, b"pre-existing").unwrap();
    validate_overwrite_destinations(true, [existing.as_path(), unique.as_path()]).unwrap();

    assert_eq!(publish(&existing, true, b"replacement"), existing);
    assert_eq!(publish(&unique, true, b"other"), unique);
    assert_eq!(std::fs::read(&existing).unwrap(), b"replacement");
    assert_eq!(std::fs::read(&unique).unwrap(), b"other");
}

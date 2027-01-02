//! Exact planned output collisions cannot destroy an earlier result in an overwrite batch.
use std::io::Write;
use std::path::{Path, PathBuf};

use megabasterd_cli::{
    error::{Error, Result},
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

fn scratch() -> Result<private_tempfile::TempDir> {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join(".ci-work/overwrite-collisions");
    std::fs::create_dir_all(&base)?;
    Ok(private_tempfile::tempdir_in(base)?)
}

fn publish(destination: &Path, overwrite: bool, bytes: &[u8]) -> Result<PathBuf> {
    let claim = Claim::acquire(destination, overwrite, |_| Ok(false))?;
    let stage = claim.temporary_name()?;
    let mut file = claim.directory.open_file(&stage, true)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    claim.publish(&stage, overwrite)?;
    claim.directory.sync()?;
    Ok(claim.path.clone())
}

#[test]
fn distinct_remote_names_collapse_to_one_path_and_overwrite_is_refused_before_publication()
-> Result<()> {
    let scratch = scratch()?;
    let tree = Tree::new(vec![
        node("root", "", 1, "Show"),
        node("first", "root", 0, "a:b.bin"),
        node("second", "root", 0, "a?b.bin"),
    ])?;
    let jobs = planner::plan(&tree, None)?;
    assert_eq!(jobs.len(), 2);
    assert_ne!(jobs[0].node.handle, jobs[1].node.handle);
    let destinations: Vec<_> = jobs
        .iter()
        .map(|job| scratch.path().join(&job.relative))
        .collect();
    assert_eq!(destinations[0], destinations[1]);
    let Err(error) =
        validate_overwrite_destinations(true, destinations.iter().map(PathBuf::as_path))
    else {
        return Err(Error::protocol("Duplicate planned output was accepted"));
    };
    assert!(matches!(&error, Error::Invalid(_)));
    assert!(error.to_string().contains("duplicate output destinations"));
    assert!(std::fs::read_dir(scratch.path())?.next().is_none());

    // Omitting overwrite preserves both results through normal claim naming.
    validate_overwrite_destinations(false, destinations.iter().map(PathBuf::as_path))?;
    let first = publish(&destinations[0], false, b"first")?;
    let second = publish(&destinations[1], false, b"second")?;
    assert_ne!(first, second);
    assert_eq!(std::fs::read(first)?, b"first");
    assert_eq!(std::fs::read(second)?, b"second");
    Ok(())
}

#[test]
fn overwrite_remains_available_for_unique_planned_destinations_and_existing_files() -> Result<()> {
    let scratch = scratch()?;
    let existing = scratch.path().join("existing.bin");
    let unique = scratch.path().join("unique.bin");
    std::fs::write(&existing, b"pre-existing")?;
    validate_overwrite_destinations(true, [existing.as_path(), unique.as_path()])?;

    assert_eq!(publish(&existing, true, b"replacement")?, existing);
    assert_eq!(publish(&unique, true, b"other")?, unique);
    assert_eq!(std::fs::read(&existing)?, b"replacement");
    assert_eq!(std::fs::read(&unique)?, b"other");
    Ok(())
}

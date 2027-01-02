//! Pure typed selection tests; no external metadata service or local file writes.
use super::*;
use crate::cli::info::folder_document;

fn node(handle: &str, parent: &str, kind: u8) -> Node {
    Node {
        handle: handle.into(),
        parent: parent.into(),
        node_type: kind,
        size: 17,
        timestamp: 0,
        name: handle.into(),
        raw_key: None,
        attrs: json!({}),
        encrypted_attrs: None,
    }
}

#[test]
fn nested_share_type_is_checked_before_planning_or_displaying() -> Result<()> {
    let tree = Tree::new(vec![
        node("root", "", 1),
        node("sub", "root", 1),
        node("first", "sub", 0),
        node("second", "sub", 0),
        node("single", "root", 1),
        node("child", "single", 0),
    ])?;
    for (kind, handle, expected, expected_type) in [
        (
            LinkType::Folder,
            None,
            vec!["first", "second", "child"],
            "Folder share",
        ),
        (
            LinkType::Folder,
            Some("first"),
            vec!["first"],
            "File (in folder share)",
        ),
        (
            LinkType::FileInFolder,
            Some("first"),
            vec!["first"],
            "File (in folder share)",
        ),
        (
            LinkType::FolderInFolder,
            Some("sub"),
            vec!["first", "second"],
            "Folder (inside folder share)",
        ),
    ] {
        let mut link = ParsedLink::new(kind);
        link.subpath = handle.map(str::to_owned);
        let jobs = folder_jobs(&link, &tree)?;
        let actual: Vec<_> = jobs.iter().map(|job| job.node.handle.as_str()).collect();
        assert_eq!(actual, expected);
        assert_eq!(folder_document(&link, &tree)?["type"], expected_type);
    }
    for (kind, handle) in [
        (LinkType::FileInFolder, Some("sub")),
        (LinkType::FileInFolder, Some("single")),
        (LinkType::FolderInFolder, Some("first")),
        (LinkType::FileInFolder, None),
        (LinkType::FolderInFolder, None),
        (LinkType::FileInFolder, Some("")),
        (LinkType::FolderInFolder, Some("")),
        (LinkType::FileInFolder, Some("absent")),
        (LinkType::FolderInFolder, Some("absent")),
    ] {
        let mut link = ParsedLink::new(kind);
        link.subpath = handle.map(str::to_owned);
        assert!(matches!(folder_jobs(&link, &tree), Err(Error::Invalid(_))));
        assert!(matches!(
            folder_document(&link, &tree),
            Err(Error::Invalid(_))
        ));
    }
    Ok(())
}

#[test]
fn nested_folder_selection_retains_special_folder_node_semantics() -> Result<()> {
    for kind in 2..=4 {
        let tree = Tree::new(vec![node("root", "", kind), node("file", "root", 0)])?;
        let mut link = ParsedLink::new(LinkType::FolderInFolder);
        link.subpath = Some("root".into());
        let jobs = folder_jobs(&link, &tree)?;
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].node.handle, "file");
        assert_eq!(folder_document(&link, &tree)?["file_count"], 1);
    }
    Ok(())
}

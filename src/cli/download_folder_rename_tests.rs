use super::*;
use crate::protocol::nodes::Node;

#[test]
fn selected_folder_file_rename_keeps_the_parent_and_source_identity() {
    let root = Path::new("out");
    let relative = PathBuf::from("Show").join("Season 1").join("e1.mkv");
    let original = root.join(&relative);
    let parent = root.join("Show").join("Season 1");
    let job = Job {
        node: Node {
            handle: "file-a".into(),
            parent: "folder-a".into(),
            node_type: 0,
            size: 42,
            timestamp: 0,
            name: "e1.mkv".into(),
            raw_key: None,
            attrs: serde_json::Value::Null,
            encrypted_attrs: None,
        },
        relative: relative.clone(),
    };
    let mut parsed = ParsedLink::new(LinkType::FileInFolder);
    parsed.subpath = Some("file-a".into());

    assert_eq!(
        folder_job_destination(root, &parsed, &job, 1, Some("new.mkv")),
        parent.join("new.mkv")
    );
    assert_eq!(
        folder_job_destination(root, &parsed, &job, 1, Some("new/name.mkv")),
        parent.join("new_name.mkv")
    );
    assert_eq!(
        folder_job_destination(root, &parsed, &job, 1, Some("CON.txt")),
        parent.join("_CON.txt")
    );
    assert_eq!(
        folder_job_destination(root, &parsed, &job, 1, None),
        original
    );
    assert_eq!(
        folder_job_destination(root, &parsed, &job, 2, Some("new.mkv")),
        original
    );
    parsed.subpath = Some("file-b".into());
    assert_eq!(
        folder_job_destination(root, &parsed, &job, 1, Some("new.mkv")),
        original
    );
    parsed.subpath = None;
    assert_eq!(
        folder_job_destination(root, &parsed, &job, 1, Some("new.mkv")),
        original
    );
    parsed.subpath = Some("file-a".into());
    for kind in [LinkType::Folder, LinkType::FolderInFolder] {
        parsed.kind = kind;
        assert_eq!(
            folder_job_destination(root, &parsed, &job, 1, Some("new.mkv")),
            original
        );
    }
    assert_eq!(job.relative, relative);
    assert_eq!(job.node.name, "e1.mkv");
    assert_eq!(job.node.handle, "file-a");
    assert_eq!(job.node.size, 42);
}

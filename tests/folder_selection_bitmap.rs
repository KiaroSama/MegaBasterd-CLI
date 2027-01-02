use megabasterd_cli::error::Result;
use megabasterd_cli::protocol::nodes::Node;
use megabasterd_cli::transfers::{folders::select_jobs, planner::Job};

fn jobs(count: usize) -> Vec<Job> {
    (1..=count)
        .map(|index| {
            let name = format!("{index}.mkv");
            Job {
                relative: name.clone().into(),
                node: Node {
                    handle: index.to_string(),
                    parent: "root".into(),
                    node_type: 0,
                    size: 12,
                    timestamp: 0,
                    name,
                    raw_key: None,
                    encrypted_attrs: None,
                    attrs: serde_json::json!({}),
                },
            }
        })
        .collect()
}

#[test]
fn selected_indexes_keep_order_and_bounds() -> Result<()> {
    for count in 0usize..=4 {
        let base = count + 2;
        for length in 0..=4 {
            for mut encoded in 0..base.pow(length) {
                let mut indices = Vec::new();
                for _ in 0..length {
                    indices.push(encoded % base);
                    encoded /= base;
                }
                let result = select_jobs(jobs(count), &[], &[], Some(&indices));
                if indices.iter().any(|index| *index == 0 || *index > count) {
                    assert!(result.is_err());
                } else {
                    let actual = result?;
                    let expected: Vec<_> = (1..=count)
                        .filter(|index| indices.contains(index))
                        .map(|index| index.to_string())
                        .collect();
                    assert_eq!(
                        actual
                            .iter()
                            .map(|job| job.node.handle.clone())
                            .collect::<Vec<_>>(),
                        expected
                    );
                }
            }
        }
    }
    let selected = select_jobs(
        jobs(4),
        &["*.mkv".into()],
        &["2.mkv".into()],
        Some(&[3, 1, 3]),
    )?;
    assert_eq!(
        selected
            .iter()
            .map(|job| job.node.handle.as_str())
            .collect::<Vec<_>>(),
        ["1", "4"]
    );
    assert!(
        select_jobs(jobs(4), &["*.mkv".into()], &["2.mkv".into()], Some(&[4])).is_err()
    );
    assert!(select_jobs(jobs(4), &["*.png".into()], &[], Some(&[])).is_err());
    Ok(())
}

#[test]
fn full_manifest_selection_keeps_all_jobs_in_source_order() -> Result<()> {
    let count = 200_000usize;
    let indices: Vec<_> = (1..=count).rev().collect();
    let selected = select_jobs(jobs(count), &[], &[], Some(&indices))?;
    assert_eq!(selected.len(), count);
    for (index, job) in selected.iter().enumerate() {
        assert_eq!(job.node.handle, (index + 1).to_string());
    }
    Ok(())
}

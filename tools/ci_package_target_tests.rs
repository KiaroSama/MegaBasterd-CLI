use super::*;

#[test]
fn package_paths_follow_cargo_metadata_not_stale_default_artifacts() -> Result<()> {
    let work = root().join(".ci-work");
    fs::create_dir_all(&work)?;
    let directory = work.join(format!(
        "package-target-{}",
        megabasterd_cli::storage::files::random_id()?
    ));
    fs::create_dir(&directory)?;
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let cleanup = Cleanup(directory);
    let default = cleanup.0.join("target");
    let custom = cleanup.0.join("custom target");
    let aliases = ["mb", "mbcli", "megabasterd-cli"];
    let metadata = |path: &Path| json!({"target_directory":path});
    let seed = |base: &Path, target: Option<&str>, bytes: &[u8]| -> Result<()> {
        let mut release = base.to_owned();
        if let Some(target) = target {
            release.push(target);
        }
        release.push("release");
        fs::create_dir_all(&release)?;
        fs::create_dir_all(base.join("package"))?;
        for alias in aliases {
            fs::write(
                release.join(format!("{alias}{}", std::env::consts::EXE_SUFFIX)),
                bytes,
            )?;
        }
        fs::write(base.join("package/megabasterd-cli-2.0.2.crate"), bytes)?;
        Ok(())
    };
    let check = |base: &Path, target: Option<&str>, bytes: &[u8]| -> Result<()> {
        let (release, source) = package_artifact_paths(&metadata(base), target)?;
        for alias in aliases {
            assert_eq!(
                fs::read(release.join(format!("{alias}{}", std::env::consts::EXE_SUFFIX)))?
                    .as_slice(),
                bytes
            );
        }
        assert_eq!(fs::read(source)?.as_slice(), bytes);
        Ok(())
    };

    seed(&custom, None, b"custom")?;
    assert!(!default.exists());
    check(&custom, None, b"custom")?;
    seed(&default, None, b"stale default")?;
    check(&custom, None, b"custom")?;
    check(&default, None, b"stale default")?;
    seed(&custom, Some("explicit-target"), b"explicit target")?;
    check(&custom, Some("explicit-target"), b"explicit target")?;

    for bad in [
        json!({}),
        json!({"target_directory":null}),
        json!({"target_directory":""}),
        json!({"target_directory":"relative"}),
        json!({"target_directory":42}),
    ] {
        assert!(package_artifact_paths(&bad, None).is_err());
    }
    assert!(!cleanup.0.join("dist").exists());
    Ok(())
}

use super::*;
use std::time::Duration;

#[test]
fn release_source_packaging_refuses_dirty_inputs_and_leaves_no_root_diagnostic() {
    let driver = include_str!("ci.rs");
    assert!(!driver.contains(concat!("--allow", "-dirty")));
    let workflow = include_str!("../.github/workflows/ci.yml");
    assert!(!workflow.contains("tee rust-version.txt"));
    assert!(workflow.contains("rustc -vV\n"));
}

#[test]
fn package_preflight_refuses_existing_output_without_changing_it() -> Result<()> {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let directory = std::env::temp_dir().join(format!(
        "mb-ci-package-{}-{nonce}",
        std::process::id()
    ));
    fs::create_dir(&directory)?;
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let cleanup = Cleanup(directory);
    let project = &cleanup.0;
    let dist = project.join("dist");
    let work = project.join(".ci-work");
    let archives = work.join("distribution");

    preflight_package_outputs(project)?;
    assert!(!dist.exists() && !work.exists());
    fs::create_dir(&work)?;
    fs::write(work.join("receipt.json"), b"other evidence")?;
    preflight_package_outputs(project)?;
    assert!(!dist.exists() && !archives.exists());
    fs::create_dir(&dist)?;
    fs::create_dir(&archives)?;
    preflight_package_outputs(project)?;

    fs::create_dir(dist.join("third-party"))?;
    fs::write(dist.join("third-party/.previous"), b"stale notice")?;
    assert!(preflight_package_outputs(project).is_err());
    assert_eq!(
        fs::read(dist.join("third-party/.previous"))?,
        b"stale notice"
    );
    assert_eq!(fs::read_dir(&archives)?.count(), 0);
    fs::remove_file(dist.join("third-party/.previous"))?;
    fs::remove_dir(dist.join("third-party"))?;

    fs::write(archives.join("previous.tar.gz"), b"old archive")?;
    assert!(preflight_package_outputs(project).is_err());
    assert_eq!(fs::read(archives.join("previous.tar.gz"))?, b"old archive");
    assert_eq!(fs::read_dir(&dist)?.count(), 0);
    assert_eq!(fs::read(work.join("receipt.json"))?, b"other evidence");
    fs::remove_file(archives.join("previous.tar.gz"))?;
    fs::remove_dir(&archives)?;
    fs::write(&archives, b"not a directory")?;
    assert!(preflight_package_outputs(project).is_err());
    assert_eq!(fs::read(&archives)?, b"not a directory");
    fs::remove_file(&archives)?;

    fs::remove_dir(&dist)?;
    fs::write(&dist, b"not a directory")?;
    assert!(preflight_package_outputs(project).is_err());
    assert_eq!(fs::read(&dist)?, b"not a directory");
    fs::remove_file(&dist)?;

    fs::remove_file(work.join("receipt.json"))?;
    fs::remove_dir(&work)?;
    fs::write(&work, b"not a directory")?;
    assert!(preflight_package_outputs(project).is_err());
    assert_eq!(fs::read(&work)?, b"not a directory");
    fs::remove_file(&work)?;

    #[cfg(unix)]
    {
        let other = project.join("other");
        fs::create_dir(&other)?;
        fs::write(other.join("marker"), b"preserved")?;
        std::os::unix::fs::symlink(&other, &dist)?;
        assert!(preflight_package_outputs(project).is_err());
        assert_eq!(fs::read(other.join("marker"))?, b"preserved");
        fs::remove_file(&dist)?;
        std::os::unix::fs::symlink(&other, &work)?;
        assert!(preflight_package_outputs(project).is_err());
        assert!(!other.join("distribution").exists());
        assert_eq!(fs::read(other.join("marker"))?, b"preserved");
        fs::remove_file(&work)?;
        fs::create_dir(&work)?;
        std::os::unix::fs::symlink(&other, &archives)?;
        assert!(preflight_package_outputs(project).is_err());
        assert_eq!(fs::read(other.join("marker"))?, b"preserved");
        fs::remove_file(&archives)?;
    }
    Ok(())
}

#[test]
fn bounded_child_fixture() {
    match std::env::var("MB_CI_FIXTURE_MODE").as_deref() {
        Ok("success") => {
            println!("bounded fixture stdout");
            eprintln!("bounded fixture stderr");
        }
        Ok("failure") => std::process::exit(7),
        Ok("wait") => {
            let (_sender, receiver) = std::sync::mpsc::channel::<()>();
            let _ = receiver.recv_timeout(Duration::from_secs(5));
        }
        _ => (),
    }
}

#[test]
fn harness_owner_preserves_streams_exit_and_rejects_expired_children() {
    let command = |mode: &str| {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", "tests::bounded_child_fixture", "--nocapture"])
            .env("MB_CI_FIXTURE_MODE", mode);
        command
    };
    let success = test_output(command("success"), Duration::from_secs(5)).unwrap();
    assert!(success.status.success());
    assert!(
        String::from_utf8(success.stdout)
            .unwrap()
            .contains("bounded fixture stdout")
    );
    assert!(
        String::from_utf8(success.stderr)
            .unwrap()
            .contains("bounded fixture stderr")
    );
    let failure = test_output(command("failure"), Duration::from_secs(5)).unwrap();
    assert_eq!(failure.status.code(), Some(7));
    let expired = test_output(command("wait"), Duration::from_millis(100)).unwrap_err();
    assert_eq!(
        expired
            .downcast_ref::<megabasterd_cli::error::Error>()
            .unwrap()
            .code(),
        "timeout"
    );
}

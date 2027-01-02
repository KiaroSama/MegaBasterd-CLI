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

#[test]
fn stale_verification_evidence_is_removed_before_preflight() -> Result<()> {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let directory = std::env::temp_dir().join(format!(
        "mb-ci-evidence-{}-{nonce}",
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
    let work = cleanup.0.join(".ci-work");
    clear_verification_evidence(&work)?;
    assert!(!work.exists());
    fs::create_dir(&work)?;
    fs::write(work.join("receipt.json"), b"old passing receipt")?;
    fs::write(work.join("source-contracts.xml"), b"old passing report")?;
    fs::write(work.join("resource-report.json"), b"preserved")?;
    fs::create_dir(work.join("results"))?;
    fs::write(work.join("results/test.txt"), b"preserved")?;
    clear_verification_evidence(&work)?;
    assert!(!work.join("receipt.json").exists());
    assert!(!work.join("source-contracts.xml").exists());
    assert_eq!(fs::read(work.join("resource-report.json"))?, b"preserved");
    assert_eq!(fs::read(work.join("results/test.txt"))?, b"preserved");
    clear_verification_evidence(&work)?;
    fs::create_dir(work.join("receipt.json"))?;
    assert!(clear_verification_evidence(&work).is_err());
    assert!(work.join("receipt.json").is_dir());
    let not_directory = cleanup.0.join("not-directory");
    fs::write(&not_directory, b"preserved")?;
    assert!(clear_verification_evidence(&not_directory).is_err());
    assert_eq!(fs::read(not_directory)?, b"preserved");
    #[cfg(unix)]
    {
        let target = cleanup.0.join("target");
        fs::create_dir(&target)?;
        fs::write(target.join("receipt.json"), b"preserved")?;
        let alias = cleanup.0.join("alias");
        std::os::unix::fs::symlink(&target, &alias)?;
        assert!(clear_verification_evidence(&alias).is_err());
        assert_eq!(fs::read(target.join("receipt.json"))?, b"preserved");
    }
    Ok(())
}

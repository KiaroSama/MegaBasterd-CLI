use super::*;
use std::time::Duration;

#[test]
fn media_cache_requires_both_regular_members() -> Result<()> {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos();
    let directory = std::env::temp_dir().join(format!(
        "mb-ci-media-pair-{}-{nonce}",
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
    let work_root = project.join(".ci-work");
    let work = work_root.join("media");
    let bin = work.join("bin");
    let ffmpeg = bin.join(format!("ffmpeg{}", std::env::consts::EXE_SUFFIX));
    let ffprobe = bin.join(format!("ffprobe{}", std::env::consts::EXE_SUFFIX));

    assert_eq!(media_cache_members(project)?, [false, false]);
    assert!(!work_root.exists());
    fs::create_dir_all(&bin)?;
    assert_eq!(media_cache_members(project)?, [false, false]);
    fs::write(&ffmpeg, b"existing ffmpeg")?;
    assert_eq!(media_cache_members(project)?, [true, false]);
    assert_eq!(fs::read(&ffmpeg)?, b"existing ffmpeg");
    fs::write(&ffprobe, b"existing ffprobe")?;
    assert_eq!(media_cache_members(project)?, [true, true]);
    fs::remove_file(&ffmpeg)?;
    assert_eq!(media_cache_members(project)?, [false, true]);
    assert_eq!(fs::read(&ffprobe)?, b"existing ffprobe");
    fs::create_dir(&ffmpeg)?;
    assert!(media_cache_members(project).is_err());
    assert!(ffmpeg.is_dir());
    fs::remove_dir(&ffmpeg)?;
    fs::remove_file(&ffprobe)?;
    fs::create_dir(&ffprobe)?;
    assert!(media_cache_members(project).is_err());
    fs::remove_dir(&ffprobe)?;

    #[cfg(unix)]
    {
        let target = project.join("marker");
        fs::write(&target, b"preserved")?;
        for member in [&ffmpeg, &ffprobe] {
            std::os::unix::fs::symlink(&target, member)?;
            assert!(media_cache_members(project).is_err());
            assert_eq!(fs::read(&target)?, b"preserved");
            fs::remove_file(member)?;
        }
        std::os::unix::fs::symlink(project.join("missing"), &ffmpeg)?;
        assert!(media_cache_members(project).is_err());
        fs::remove_file(&ffmpeg)?;
        let target_dir = project.join("elsewhere");
        fs::create_dir(&target_dir)?;
        fs::write(target_dir.join("marker"), b"preserved")?;
        for parent in [&bin, &work, &work_root] {
            fs::remove_dir(parent)?;
            std::os::unix::fs::symlink(&target_dir, parent)?;
            assert!(media_cache_members(project).is_err());
            assert_eq!(fs::read(target_dir.join("marker"))?, b"preserved");
            fs::remove_file(parent)?;
        }
    }

    for parent in [&bin, &work, &work_root] {
        fs::create_dir_all(parent)?;
        fs::remove_dir(parent)?;
        fs::write(parent, b"not a directory")?;
        assert!(media_cache_members(project).is_err());
        assert_eq!(fs::read(parent)?, b"not a directory");
        fs::remove_file(parent)?;
    }
    Ok(())
}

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

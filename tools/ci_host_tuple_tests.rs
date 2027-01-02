use super::*;

#[test]
fn package_suffix_resolves_host_tuple_to_the_supported_native_triple() -> Result<()> {
    for (os, arch, native) in [
        ("linux", "x86_64", "x86_64-unknown-linux-gnu"),
        ("linux", "aarch64", "aarch64-unknown-linux-gnu"),
        ("windows", "x86_64", "x86_64-pc-windows-msvc"),
        ("windows", "aarch64", "aarch64-pc-windows-msvc"),
    ] {
        assert_eq!(native_distribution_target(os, arch)?, native);
        for (target, expected) in [
            (None, None),
            (Some(native), Some(native)),
            (Some("host-tuple"), Some(native)),
            (Some("explicit-target"), Some("explicit-target")),
        ] {
            assert_eq!(
                package_target_suffix(target, native, native)?,
                expected
            );
        }
    }
    Ok(())
}

#[test]
fn host_tuple_rejects_a_different_compiled_target_without_changing_other_suffixes() -> Result<()> {
    let native = "x86_64-unknown-linux-gnu";
    let unsupported = "x86_64-unknown-linux-musl";
    assert!(package_target_suffix(Some("host-tuple"), native, unsupported).is_err());
    assert_eq!(
        package_target_suffix(None, native, unsupported)?,
        None
    );
    assert_eq!(
        package_target_suffix(Some("explicit-target"), native, unsupported)?,
        Some("explicit-target")
    );
    assert!(native_distribution_target("macos", "aarch64").is_err());
    Ok(())
}

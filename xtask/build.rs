fn main() -> Result<(), std::env::VarError> {
    println!("cargo:rerun-if-changed=build.rs");
    println!(
        "cargo:rustc-env=MBCLI_XTASK_TARGET={}",
        std::env::var("TARGET")?
    );
    Ok(())
}

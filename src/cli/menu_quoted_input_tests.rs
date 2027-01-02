//! Download wizard input-source normalization through its finite-input seam.

use super::{Outcome, Wizard, run_with};
use std::{ffi::OsString, fs, path::Path};
use zeroize::Zeroizing;

#[test]
fn quoted_local_lists_keep_input_option_and_links_remain_positional()
-> Result<(), Box<dyn std::error::Error>> {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join(".ci-work/menu-quoted-input");
    fs::create_dir_all(&base)?;
    let scratch = crate::test_support::tempdir_in(base)?;
    let listing = scratch.path().join("links with  spaces.txt");
    fs::write(&listing, b"synthetic input list")?;
    let path = listing.to_str().ok_or("fixture path must be UTF-8")?;
    let link = "https://mega.nz/file/TEST#SYNTHETIC";
    let other = "https://mega.nz/file/OTHER#SYNTHETIC";
    for (source, expected) in [
        (path.to_owned(), vec!["-i", path]),
        (format!("\"{path}\""), vec!["-i", path]),
        (format!("'{path}'"), vec!["-i", path]),
        (format!("\"{link}\""), vec![link]),
        (format!("\"{link}\" {other}"), vec![link, other]),
    ] {
        let mut answers = [source.as_str(), "", "", "", "", "", "", "", ""].into_iter();
        let outcome = run_with(
            Wizard::Download,
            scratch.path(),
            |_, _| Ok(answers.next().map(|value| Zeroizing::new(value.to_owned()))),
            |_| Ok(()),
        )?;
        let Outcome::Ready(args) = outcome else {
            return Err("expected completed wizard".into());
        };
        let mut prefix = vec!["mb", "download"];
        prefix.extend(expected);
        let prefix: Vec<_> = prefix.into_iter().map(OsString::from).collect();
        assert_eq!(&args[..prefix.len()], prefix.as_slice());
        assert_eq!(args.get(prefix.len()), Some(&OsString::from("-o")));
        assert!(answers.next().is_none());
    }
    Ok(())
}

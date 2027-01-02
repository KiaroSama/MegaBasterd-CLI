//! Compatibility checksums. MD5 is for identifying existing files, never authentication.
use crate::{
    error::{Error, Result},
    services::local_crypto::{open_source, require_unchanged},
};
use md5::{Digest, Md5};
use std::{fs::File, io::Read, path::Path};

pub fn file_md5(path: &Path) -> Result<String> {
    let (_directory, mut file) = open_source(path)?;
    checksum(&mut file, |_| Ok(()))
}

fn checksum(file: &mut File, mut after_read: impl FnMut(&mut File) -> Result<()>) -> Result<String> {
    let before = file.metadata()?;
    let mut remaining = before.len();
    let mut digest = Md5::new();
    let mut block = [0u8; 64 * 1024];
    // Bound the read to the size observed on the held handle, even if a writer
    // is appending. Do not return a partial or mixed checksum on a detected change.
    while remaining > 0 {
        let limit = remaining.min(block.len() as u64) as usize;
        let count = file.read(&mut block[..limit])?;
        if count == 0 {
            return Err(Error::integrity(
                "Input file changed during local processing",
            ));
        }
        digest.update(&block[..count]);
        remaining -= count as u64;
        after_read(file)?;
    }
    if file.read(&mut block[..1])? != 0 {
        return Err(Error::integrity(
            "Input file changed during local processing",
        ));
    }
    require_unchanged(file, &before)?;
    Ok(hex::encode(digest.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs::FileTimes,
        io::{Seek, SeekFrom, Write},
        time::{Duration, UNIX_EPOCH},
    };

    fn source(bytes: &[u8]) -> Result<(crate::test_support::TempDir, File)> {
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join(".ci-work/file-checksum");
        std::fs::create_dir_all(&base)?;
        let scratch = crate::test_support::tempdir_in(base)?;
        let mut file = tempfile::tempfile_in(scratch.path())?;
        file.write_all(bytes)?;
        file.rewind()?;
        Ok((scratch, file))
    }

    #[test]
    fn empty_and_stationary_checksum_remain_compatible() -> Result<()> {
        for (bytes, expected) in [
            (Vec::new(), "d41d8cd98f00b204e9800998ecf8427e"),
            ([b'A', b'B'].repeat(65_536), "6b6155adb17eba1b139ede1f59a63bb0"),
        ] {
            let (_scratch, mut file) = source(&bytes)?;
            assert_eq!(checksum(&mut file, |_| Ok(()))?, expected);
        }
        Ok(())
    }

    #[test]
    fn rejects_shortened_and_extended_files_between_reads() -> Result<()> {
        for size in [65_536, 131_073] {
            let (_scratch, mut file) = source(&vec![b'A'; 131_072])?;
            let mut first = true;
            let error = checksum(&mut file, |held| {
                if first {
                    first = false;
                    held.set_len(size)?;
                }
                Ok(())
            });
            assert!(!first);
            assert!(matches!(error, Err(Error::Integrity(_))));
        }
        Ok(())
    }

    #[test]
    fn rejects_same_length_rewrite_with_changed_mtime_between_reads() -> Result<()> {
        let (_scratch, mut file) = source(&vec![b'A'; 131_072])?;
        file.set_times(
            FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(1_700_000_000)),
        )?;
        let mut first = true;
        let error = checksum(&mut file, |held| {
            if first {
                first = false;
                let position = held.stream_position()?;
                held.seek(SeekFrom::Start(0))?;
                held.write_all(&vec![b'B'; 131_072])?;
                held.seek(SeekFrom::Start(position))?;
                held.set_times(
                    FileTimes::new()
                        .set_modified(UNIX_EPOCH + Duration::from_secs(1_700_000_002)),
                )?;
            }
            Ok(())
        });
        assert!(!first);
        assert!(matches!(error, Err(Error::Integrity(_))));
        Ok(())
    }
}

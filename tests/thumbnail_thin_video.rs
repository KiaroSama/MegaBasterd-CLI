#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

use image::GenericImageView;
use megabasterd_cli::{services::thumbnails::generate_thumbnail, transfers::control::Control};
use sha2::{Digest, Sha256};

#[test]
fn thin_video_frames_remain_nonzero_without_upscaling() {
    let ffmpeg = std::env::var_os("MEGABASTERD_FFMPEG")
        .map(PathBuf::from)
        .expect("Native media CI must supply its verified ffmpeg/ffprobe pair");
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join(".ci-work/media-codecs");
    std::fs::create_dir_all(&root).unwrap();
    let scratch = private_tempfile::tempdir_in(root).unwrap();
    for (name, bytes, hash, expected) in [
        (
            "2x1024-gray.mp4",
            include_bytes!("fixtures/media/2x1024-gray.mp4").as_slice(),
            "c2e964117b388fa4aa19939932cd1c169202e1a450fee3a66e960ae95537804e",
            (1, 250),
        ),
        (
            "1024x2-gray.mp4",
            include_bytes!("fixtures/media/1024x2-gray.mp4").as_slice(),
            "0ad5ad3d4457a5b4ef1ed0059f9cbbfa9e7ca8ebc5b14bb9c1f8f97f3e100b7c",
            (250, 1),
        ),
    ] {
        assert_eq!(hex::encode(Sha256::digest(bytes)), hash);
        let source = scratch.path().join(name);
        std::fs::write(&source, bytes).unwrap();
        let thumbnail = generate_thumbnail(&source, Some(&ffmpeg), &Control::new()).unwrap();
        assert_eq!((thumbnail.width, thumbnail.height), expected);
        assert!(thumbnail.jpeg.starts_with(&[0xff, 0xd8]));
        let image = image::load_from_memory(&thumbnail.jpeg).unwrap();
        assert_eq!(image.dimensions(), expected);
        for pixel in image.to_rgb8().pixels() {
            assert!(
                pixel.0.iter().all(|&channel| (112..=144).contains(&channel)),
                "real codec thumbnail did not preserve the gray frame"
            );
        }
        assert_eq!(std::fs::read(source).unwrap(), bytes);
    }
}

#[path = "common/private_tempfile.rs"]
mod private_tempfile;

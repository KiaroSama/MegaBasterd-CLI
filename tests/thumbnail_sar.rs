use image::GenericImageView;
use megabasterd_cli::{
    error::{Error, Result},
    services::thumbnails::generate_thumbnail,
    transfers::control::Control,
};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

#[test]
fn video_thumbnail_uses_display_aspect_and_keeps_coded_size_bounds() -> Result<()> {
    let ffmpeg = std::env::var_os("MEGABASTERD_FFMPEG")
        .map(PathBuf::from)
        .ok_or_else(|| Error::invalid("Native media CI must supply ffmpeg/ffprobe"))?;
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join(".ci-work/media-codecs");
    std::fs::create_dir_all(&root)?;
    let scratch = private_tempfile::tempdir_in(root)?;
    for (name, bytes, digest, expected) in [
        (
            "wide-sar.mp4",
            include_bytes!("fixtures/media_sar/wide-sar.mp4").as_slice(),
            "e2f2ced0a5647d643b0ca4ca0134dc3fb7bf18eda42ea557253cc1faa6cd9383",
            (250, 94),
        ),
        (
            "narrow-sar.mp4",
            include_bytes!("fixtures/media_sar/narrow-sar.mp4").as_slice(),
            "e7a9e7d24ed680fa861a027a65bcaa656ffb4c3d29900543a748c1468a654597",
            (160, 240),
        ),
        (
            "square-sar.mp4",
            include_bytes!("fixtures/media_sar/square-sar.mp4").as_slice(),
            "b42509d6ce3ec465e27b533445d27d8b0f2b3391c004cb4a2489ae5a797d06e9",
            (250, 188),
        ),
        (
            "small-wide-sar.mp4",
            include_bytes!("fixtures/media_sar/small-wide-sar.mp4").as_slice(),
            "913302b75e2191b68cdb585e09d96d8293f2274fbb519f0981485ca98241de19",
            (80, 20),
        ),
        (
            "unknown-sar.mp4",
            include_bytes!("fixtures/media_sar/unknown-sar.mp4").as_slice(),
            "37cf3086d69c9582c69ecffd3cb78ec308847e60eebf4964c8d7d39e78299dd9",
            (250, 188),
        ),
        (
            "thin-wide-sar.mp4",
            include_bytes!("fixtures/media_sar/thin-wide-sar.mp4").as_slice(),
            "7b8cb20912d91a08b49b8521b900ca10872fc1278073a94d3454ce9396fb5986",
            (250, 1),
        ),
    ] {
        assert_eq!(hex::encode(Sha256::digest(bytes)), digest);
        let source = scratch.path().join(name);
        std::fs::write(&source, bytes)?;
        let thumbnail = generate_thumbnail(&source, Some(&ffmpeg), &Control::new())?;
        assert_eq!((thumbnail.width, thumbnail.height), expected, "{name}");
        assert!(thumbnail.jpeg.starts_with(&[0xff, 0xd8]), "{name}");
        let image = image::load_from_memory(&thumbnail.jpeg)
            .map_err(|_| Error::protocol("Invalid generated JPEG in SAR fixture"))?;
        assert_eq!(image.dimensions(), expected, "{name}");
        assert_eq!(image.color(), image::ColorType::Rgb8);
        for pixel in image.to_rgb8().pixels() {
            assert!(
                pixel.0[0] <= 12 && pixel.0[1] >= 110 && pixel.0[2] <= 12,
                "real codec thumbnail did not preserve the green frame: {name}"
            );
        }
        // The final re-encode is a square-pixel JFIF, not merely an
        // intermediate compressed frame whose SAR depends on metadata.
        let jfif = thumbnail
            .jpeg
            .windows(5)
            .position(|window| window == b"JFIF\0")
            .ok_or_else(|| Error::protocol("Generated JPEG has no JFIF header"))?;
        assert_eq!(
            thumbnail.jpeg.get(jfif + 7..jfif + 12),
            Some(&[0u8, 0, 1, 0, 1][..])
        );
        assert_eq!(std::fs::read(source)?, bytes);
    }
    Ok(())
}

#[path = "common/private_tempfile.rs"]
mod private_tempfile;

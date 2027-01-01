// SPDX-License-Identifier: GPL-3.0-or-later
#![allow(clippy::unwrap_used)]

use std::{fs, io::Cursor, path::Path};

use image::{DynamicImage, GenericImageView, ImageFormat, Rgb, RgbImage};
use megabasterd_cli::{
    services::thumbnails::{generate_thumbnail, supports},
    transfers::control::Control,
};

#[test]
fn jpeg_and_tiff_aliases_use_the_same_bounded_local_decoder() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join(".ci-work/thumbnail-format-aliases");
    fs::create_dir_all(&root).unwrap();
    let scratch = private_tempfile::tempdir_in(root).unwrap();
    let image = DynamicImage::ImageRgb8(RgbImage::from_pixel(24, 12, Rgb([30, 160, 60])));
    let control = Control::new();
    for (format, extensions) in [
        (ImageFormat::Tiff, ["tiff", "tif", "TIF"]),
        (ImageFormat::Jpeg, ["jpg", "jfif", "JFIF"]),
    ] {
        let mut encoded = Cursor::new(Vec::new());
        image.write_to(&mut encoded, format).unwrap();
        let bytes = encoded.into_inner();
        let mut expected = None;
        for (index, extension) in extensions.iter().enumerate() {
            let lower = extension.to_ascii_lowercase();
            assert_eq!(ImageFormat::from_extension(&lower), Some(format));
            assert!(supports(&lower), "attachment classification: {extension}");
            let source = scratch.path().join(format!("fixture-{index}.{extension}"));
            fs::write(&source, &bytes).unwrap();
            let thumbnail = generate_thumbnail(&source, None, &control).unwrap();
            assert_eq!((thumbnail.width, thumbnail.height), (24, 12));
            assert!(thumbnail.warning.is_none());
            assert!(thumbnail.jpeg.starts_with(&[0xff, 0xd8]));
            assert!(thumbnail.jpeg.len() <= 1024 * 1024);
            let decoded = image::load_from_memory(&thumbnail.jpeg).unwrap();
            assert_eq!(decoded.dimensions(), (24, 12));
            assert_eq!(fs::read(&source).unwrap(), bytes);
            if let Some(ref prior) = expected {
                assert_eq!(&thumbnail.jpeg, prior);
            } else {
                expected = Some(thumbnail.jpeg);
            }
        }
    }

    for extension in ["tif", "jfif"] {
        let source = scratch.path().join(format!("corrupt.{extension}"));
        let bytes = b"not an encoded image";
        fs::write(&source, bytes).unwrap();
        assert!(supports(extension));
        assert!(generate_thumbnail(&source, None, &control).is_err());
        assert_eq!(fs::read(source).unwrap(), bytes);
    }
    for extension in [
        "jpg", "jpeg", "png", "gif", "bmp", "webp", "tiff", "mp4", "m4v", "3gp",
    ] {
        assert!(supports(extension));
    }
    for extension in ["txt", "pdf", "exe", "ico", "avif", "heic", "svg", ""] {
        assert!(!supports(extension));
    }
}

#[path = "common/private_tempfile.rs"]
mod private_tempfile;

use image::{GenericImageView, Rgb, RgbImage, codecs::jpeg::JpegEncoder};
use megabasterd_cli::{
    error::{Error, Result},
    services::thumbnails::generate_thumbnail,
    transfers::control::Control,
};
use std::fs;

fn jpeg_with_orientation(width: u32, height: u32, orientation: Option<u8>) -> Result<Vec<u8>> {
    let image = RgbImage::from_fn(width, height, |x, _| {
        Rgb(if x < width / 2 {
            [240, 20, 20]
        } else {
            [20, 240, 20]
        })
    });
    let mut jpeg = Vec::new();
    JpegEncoder::new_with_quality(&mut jpeg, 95)
        .encode_image(&image)
        .map_err(|_| Error::invalid("Synthetic JPEG encode failed"))?;
    if let Some(orientation) = orientation {
        // APP1 EXIF: little-endian TIFF, one IFD0 SHORT Orientation tag.
        let exif = [
            0xff, 0xe1, 0, 34, b'E', b'x', b'i', b'f', 0, 0, b'I', b'I',
            42, 0, 8, 0, 0, 0, 1, 0, 0x12, 1, 3, 0, 1, 0, 0, 0,
            orientation, 0, 0, 0, 0, 0, 0, 0,
        ];
        drop(jpeg.splice(2..2, exif));
    }
    Ok(jpeg)
}

#[test]
fn synthetic_exif_orientation_is_applied_to_pixels_and_reported_dimensions() -> Result<()> {
    let temporary = private_tempfile::tempdir()?;
    let source = temporary.path().join("input.jpg");
    let control = Control::new();
    for (orientation, input, expected, red_at_first) in [
        (None, (80, 40), (80, 40), true),
        (Some(1), (80, 40), (80, 40), true),
        (Some(2), (80, 40), (80, 40), false),
        (Some(6), (80, 40), (40, 80), true),
        (Some(8), (80, 40), (40, 80), false),
        (Some(9), (80, 40), (80, 40), true),
        (Some(6), (800, 400), (125, 250), true),
    ] {
        let jpeg = jpeg_with_orientation(input.0, input.1, orientation)?;
        fs::write(&source, &jpeg)?;
        let thumbnail = generate_thumbnail(&source, None, &control)?;
        let decoded = image::load_from_memory(&thumbnail.jpeg)
            .map_err(|_| Error::invalid("Synthetic thumbnail decode failed"))?;
        assert_eq!(decoded.dimensions(), expected);
        assert_eq!((thumbnail.width, thumbnail.height), expected);
        let rgb = decoded.to_rgb8();
        let points = if expected.0 > expected.1 {
            [
                (expected.0 / 4, expected.1 / 2),
                (expected.0 * 3 / 4, expected.1 / 2),
            ]
        } else {
            [
                (expected.0 / 2, expected.1 / 4),
                (expected.0 / 2, expected.1 * 3 / 4),
            ]
        };
        for ((x, y), red) in points.into_iter().zip([red_at_first, !red_at_first]) {
            let pixel = rgb.get_pixel(x, y);
            let (dominant, other) = if red {
                (pixel[0], pixel[1])
            } else {
                (pixel[1], pixel[0])
            };
            assert!(dominant > 180 && other < 80, "{orientation:?}: {pixel:?}");
        }
        assert_eq!(fs::read(&source)?, jpeg);
        assert!(thumbnail.warning.is_none());
    }
    Ok(())
}

#[path = "common/private_tempfile.rs"]
mod private_tempfile;

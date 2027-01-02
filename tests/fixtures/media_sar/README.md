# Synthetic silent video aspect-ratio fixtures

These original, generated green frames contain no audio, user media or external
assets. Created locally with FFmpeg 7.1.6 / libx264 for this repository, under
its GPL-3.0-or-later terms. The native test decodes with the repository's
verified FFmpeg/ffprobe pair through its existing regular-file fd path.

Each input is generated with these settings (substitute the case dimensions
and sample aspect ratio):

```sh
ffmpeg -v error -f lavfi -i 'color=c=green:s=320x240:r=1:d=1,setsar=2/1' \
    -an -c:v libx264 -preset ultrafast -tune stillimage -pix_fmt yuv420p \
    -frames:v 1 -map_metadata -1 -movflags +faststart wide-sar.mp4
```

| File | Bytes | Coded-size / SAR | Final JPEG |
| --- | ---: | --- | --- |
| wide-sar.mp4 | 1683 | 320x240 / 2:1 | 250x94 |
| narrow-sar.mp4 | 1687 | 320x240 / 1:2 | 160x240 |
| square-sar.mp4 | 1683 | 320x240 / 1:1 | 250x188 |
| small-wide-sar.mp4 | 1465 | 80x40 / 2:1 | 80x20 |
| unknown-sar.mp4 | 1666 | 320x240 / unset | 250x188 |
| thin-wide-sar.mp4 | 1461 | 400x4 / 10:1 | 250x1 |

Each file's SHA-256 is pinned in `tests/thumbnail_sar.rs`. The encoded fixtures
have fixed observed ffprobe metadata; the unknown case is generated with
`setsar=0/1` and has no reported sample or display aspect ratio. The final
JPEG must fit both the decoded coded dimensions and the 250x250 limit, use
square-pixel JFIF metadata, and retain the display ratio as closely as integer
pixel dimensions allow. The thin case stays at least one pixel.

Local source-equivalent FFmpeg extraction and RGB JPEG re-encoding are separate
from native Rust test execution; no live MEGA transfer is needed.

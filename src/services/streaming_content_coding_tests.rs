use reqwest::header::InvalidHeaderValue;

use super::{HeaderMap, HeaderValue, unexpected_content_encoding};

#[test]
fn identity_coding_accepts_only_ascii_case_variants() -> Result<(), InvalidHeaderValue> {
    let mut headers = HeaderMap::new();
    assert!(!unexpected_content_encoding(&headers));
    for (value, unexpected) in [
        (&b"identity"[..], false),
        (&b"Identity"[..], false),
        (&b"IDENTITY"[..], false),
        (&b"iDeNtItY"[..], false),
        (&b"gzip"[..], true),
        (&b"br"[..], true),
        (&b"identity, gzip"[..], true),
        (&b"identity, identity"[..], true),
        (&b""[..], true),
        (&b"identity "[..], true),
        (&b"identit\xff"[..], true),
    ] {
        headers.insert(
            reqwest::header::CONTENT_ENCODING,
            HeaderValue::from_bytes(value)?,
        );
        assert_eq!(unexpected_content_encoding(&headers), unexpected, "{value:?}");
    }
    Ok(())
}

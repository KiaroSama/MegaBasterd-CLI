use super::{http, validate_header_token};
use crate::error::{Error, Result};

#[test]
fn header_only_stream_token_validation_matches_header_parsing() -> Result<()> {
    for value in ["sample", "sample value"] {
        validate_header_token(Some(value), false)?;
        let head = format!("GET / HTTP/1.1\r\nAuthorization: Bearer {value}\r\n\r\n");
        let request = http::Request::parse(head.as_bytes())?;
        assert!(http::bearer_matches(&request, Some(value), false));
    }

    for value in [" sample", "sample ", " sample ", " ", "\u{2003}sample"] {
        let Err(error) = validate_header_token(Some(value), false) else {
            panic!("Expected an invalid header-only stream token");
        };
        assert!(matches!(&error, Error::Invalid(_)));
        assert_eq!(
            error.to_string(),
            Error::invalid("Header-only stream tokens must not start or end with whitespace")
                .to_string()
        );
        let head = format!("GET / HTTP/1.1\r\nAuthorization: Bearer {value}\r\n\r\n");
        let request = http::Request::parse(head.as_bytes())?;
        assert!(!http::bearer_matches(&request, Some(value), false));
    }

    for token in [None, Some("")] {
        validate_header_token(token, false)?;
    }
    Ok(())
}

#[test]
fn explicitly_enabled_query_token_keeps_literal_whitespace() -> Result<()> {
    let value = " sample ";
    validate_header_token(Some(value), true)?;
    let request = http::Request::parse(b"GET /?token=%20sample%20 HTTP/1.1\r\n\r\n")?;
    assert!(http::bearer_matches(&request, Some(value), true));
    assert!(!http::bearer_matches(&request, Some("sample"), true));
    Ok(())
}

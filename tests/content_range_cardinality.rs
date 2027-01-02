use megabasterd_cli::error::Error;
use megabasterd_cli::protocol::ranges::{ByteRange, validate_response};
use reqwest::header::{CONTENT_LENGTH, CONTENT_RANGE, HeaderMap, HeaderValue};

#[test]
fn partial_response_requires_one_content_range_field() {
    let range = ByteRange {
        start: 1024,
        end: 2047,
    };
    for (values, accepted) in [
        (vec![], false),
        (vec!["bytes 1024-2047/4096"], true),
        (vec!["BYTES 1024-2047/4096"], true),
        (vec!["bytes 0-1023/4096"], false),
        (vec!["bytes 1024-2047/8192"], false),
        (vec!["bytes 1024-2047/4096", "bytes 1024-2047/4096"], false),
        (vec!["bytes 1024-2047/4096", "bytes 0-1023/4096"], false),
        (vec!["bytes 0-1023/4096", "bytes 1024-2047/4096"], false),
        (vec!["bytes 1024-2047/4096, bytes 0-1023/4096"], false),
        (vec!["bytes 1024-2047/4096", "invalid"], false),
    ] {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_LENGTH, HeaderValue::from_static("1024"));
        for value in values {
            headers.append(CONTENT_RANGE, HeaderValue::from_static(value));
        }
        let result = validate_response(206, &headers, range, 4096);
        if accepted {
            assert!(result.is_ok());
        } else {
            assert!(matches!(result, Err(Error::Protocol(_))));
        }
    }
}

#[test]
fn complete_response_without_content_range_is_unchanged() {
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_LENGTH, HeaderValue::from_static("4096"));
    assert!(
        validate_response(
            200,
            &headers,
            ByteRange {
                start: 0,
                end: 4095
            },
            4096
        )
        .is_ok()
    );
}

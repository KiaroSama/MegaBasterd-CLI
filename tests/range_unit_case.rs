use megabasterd_cli::protocol::ranges::{ByteRange, RequestRangeError, request_range};

#[test]
fn byte_range_unit_is_ascii_case_insensitive() {
    for unit in ["bytes", "BYTES", "ByTeS"] {
        for (value, expected) in [
            ("2-5", ByteRange { start: 2, end: 5 }),
            ("4-", ByteRange { start: 4, end: 9 }),
            ("-3", ByteRange { start: 7, end: 9 }),
            ("8-20", ByteRange { start: 8, end: 9 }),
        ] {
            let header = format!("{unit}={value}");
            assert_eq!(request_range(Some(&header), 10), Ok(Some(expected)));
        }
    }
}

#[test]
fn range_unit_case_preserves_syntax_and_unsatisfiable_classification() {
    for header in [
        "ITEMS=0-1",
        "BYTES",
        "BYTES==0-1",
        "BYTES =0-1",
        "BYTES=0-1,4-5",
        "BYTES=bad-3",
        "BYTES=18446744073709551616-",
    ] {
        assert_eq!(
            request_range(Some(header), 10),
            Err(RequestRangeError::Malformed)
        );
    }
    for header in ["ByTeS=20-30", "BYTES=5-3", "Bytes=-0"] {
        assert_eq!(
            request_range(Some(header), 10),
            Err(RequestRangeError::Unsatisfiable)
        );
    }
    assert_eq!(
        request_range(Some("BYTES=0-0"), 0),
        Err(RequestRangeError::Unsatisfiable)
    );
}

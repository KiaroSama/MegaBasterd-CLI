use megabasterd_cli::transfers::planner::filename;

#[test]
fn windows_reserved_device_digits_are_escaped_without_rewriting_other_names() {
    for prefix in ["CoM", "lPt"] {
        for digit in ['1', '2', '3', '4', '5', '6', '7', '8', '9', '¹', '²', '³'] {
            for suffix in ["", ".txt", ".tar.gz"] {
                let name = format!("{prefix}{digit}{suffix}");
                assert_eq!(filename(&name), format!("_{name}"), "{name}");
            }
        }
    }
    for name in [
        "COM0",
        "LPT0",
        "COM10",
        "LPT10",
        "COM⁴",
        "LPT⁴",
        "COM１２",
        "LPT١",
        "COM¹x",
        "LPT²x",
        "xCOM³.txt",
        "xLPT¹.tar.gz",
    ] {
        assert_eq!(filename(name), name, "{name}");
    }
    for name in ["CON", "PrN.txt", "AUX.tar.gz", "nul"] {
        assert_eq!(filename(name), format!("_{name}"), "{name}");
    }
}

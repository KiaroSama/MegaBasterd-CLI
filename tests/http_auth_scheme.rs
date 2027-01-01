#![allow(clippy::unwrap_used)]

use megabasterd_cli::services::http::{Request, bearer_matches, proxy_password_matches};

fn request(header: &str, target: &str) -> Request {
    Request::parse(format!("GET {target} HTTP/1.1\r\n{header}\r\n").as_bytes()).unwrap()
}

#[test]
fn authentication_scheme_is_case_insensitive_but_credentials_are_not() {
    for scheme in ["Bearer", "bearer", "bEaReR", "BEARER"] {
        let correct = request(&format!("Authorization: {scheme} Fixture\r\n"), "/");
        assert!(bearer_matches(&correct, Some("Fixture"), false));
        let wrong = request(
            &format!("Authorization: {scheme} fixture\r\n"),
            "/?token=Fixture",
        );
        assert!(!bearer_matches(&wrong, Some("Fixture"), true));
    }
    for scheme in ["Basic", "basic", "bAsIc", "BASIC"] {
        let correct = request(
            &format!("Proxy-Authorization: {scheme} dXNlcjpGaXh0dXJl\r\n"),
            "/",
        );
        assert!(proxy_password_matches(&correct, "Fixture"));
        assert!(!proxy_password_matches(&correct, "fixture"));
    }
}

#[test]
fn scheme_matching_preserves_existing_header_and_query_boundaries() {
    let unrecognized = request("Authorization: Other wrong\r\n", "/?token=Fixture");
    assert!(bearer_matches(&unrecognized, Some("Fixture"), true));
    assert!(!bearer_matches(&unrecognized, Some("Fixture"), false));
    let query = request("", "/?access_token=Fixture");
    assert!(bearer_matches(&query, Some("Fixture"), true));
    assert!(!bearer_matches(&query, Some("Fixture"), false));
    let spaced = request("Authorization: bearer   Fixture\r\n", "/");
    assert!(bearer_matches(&spaced, Some("Fixture"), false));
    let malformed = request("Authorization: bearer malformed\r\n", "/?token=Fixture");
    assert!(!bearer_matches(&malformed, Some("Fixture"), true));

    for header in [
        "Proxy-Authorization: basic invalid!\r\n",
        "Proxy-Authorization: bAsIc dXNlcg==\r\n",
        "Proxy-Authorization: basic /w==\r\n",
        "Proxy-Authorization: basic  dXNlcjpGaXh0dXJl\r\n",
        "Authorization: basic dXNlcjpGaXh0dXJl\r\n",
        "Proxy-Authorization: bearer dXNlcjpGaXh0dXJl\r\n",
    ] {
        assert!(!proxy_password_matches(
            &request(header, "/?token=Fixture"),
            "Fixture"
        ));
    }
}

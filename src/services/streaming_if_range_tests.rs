// SPDX-License-Identifier: GPL-3.0-or-later
//! Conditional byte-range requests over an authenticated synthetic loopback stream.
#![allow(clippy::unwrap_used)]

use super::*;
use crate::protocol::{
    metadata::DownloadSource,
    test_peer::{self, Response},
};
use serde_json::Value;
use std::net::Shutdown;
use zeroize::Zeroizing;

fn local(server: &StreamServer, request: &str) -> (u16, String, Vec<u8>) {
    let timeout = Duration::from_secs(5);
    let address = server.address().unwrap();
    let mut client = TcpStream::connect_timeout(&address, timeout).unwrap();
    client.set_read_timeout(Some(timeout)).unwrap();
    client.set_write_timeout(Some(timeout)).unwrap();
    let (mut accepted, _) = test_peer::accept_ready(&server.listener, timeout).unwrap();
    accepted.set_write_timeout(Some(timeout)).unwrap();
    let raw = std::thread::scope(|scope| {
        let task = scope.spawn(|| {
            let outcome = server.handle(&mut accepted, &Control::new());
            let _ = accepted.shutdown(Shutdown::Both);
            outcome
        });
        client.write_all(request.as_bytes()).unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        let mut output = Vec::new();
        client.take(4096).read_to_end(&mut output).unwrap();
        task.join().unwrap().unwrap();
        output
    });
    let boundary = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let headers = String::from_utf8(raw[..boundary].to_vec()).unwrap();
    let status = headers
        .split_ascii_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, headers, raw[boundary..].to_vec())
}

fn request(method: &str, authorized: bool, fields: &str) -> String {
    let auth = if authorized {
        "Authorization: Bearer synthetic-token\r\n"
    } else {
        ""
    };
    format!("{method} / HTTP/1.1\r\nHost: localhost\r\n{auth}{fields}\r\n")
}

fn source(address: SocketAddr, size: u64) -> FileInfo {
    let vectors: Value =
        serde_json::from_str(include_str!("../../tests/fixtures/transfers/vectors.json")).unwrap();
    let vector = vectors["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|value| value["size"].as_u64() == Some(size))
        .unwrap();
    FileInfo {
        name: "synthetic.bin".into(),
        size,
        raw_key: Zeroizing::new(hex::decode(vector["raw_key"].as_str().unwrap()).unwrap()),
        url: format!("https://testserver.com:{}/cdn", address.port()),
        handle: "fixture".into(),
        public_id: "fixture".into(),
        source: DownloadSource::Public,
    }
}

#[test]
fn unverified_if_range_ignores_range_without_changing_ordinary_range_requests() {
    let ((), calls) = test_peer::with_peer(
        |request| {
            assert_eq!(request.method, "GET");
            assert_eq!(request.path, "/cdn");
            let (start, end) = request.headers["range"]
                .strip_prefix("bytes=")
                .unwrap()
                .split_once('-')
                .unwrap();
            let (start, end): (usize, usize) = (start.parse().unwrap(), end.parse().unwrap());
            let ciphertext = include_bytes!("../../tests/fixtures/transfers/ciphertext-17.bin");
            Some(Response {
                status: 206,
                headers: vec![("Content-Range".into(), format!("bytes {start}-{end}/17"))],
                body: ciphertext[start..=end].to_vec(),
            })
        },
        |address| {
            let server = StreamServer::bind(
                "127.0.0.1",
                0,
                Api::test_peer(address).unwrap(),
                source(address, 17),
                Some("synthetic-token".into()),
                false,
            )
            .unwrap();
            let plaintext: Vec<u8> = (0..17).map(|i| ((13 * i + 7) % 256) as u8).collect();
            for (fields, expected_status, expected_bytes, content_range) in [
                ("Range: bytes=2-4\r\n", 206, &plaintext[2..5], Some("bytes 2-4/17")),
                ("Range: bytes=2-4\r\nIf-Range: \"old\"\r\n", 200, plaintext.as_slice(), None),
                ("Range: bytes=2-4\r\nIf-Range: W/\"old\"\r\n", 200, plaintext.as_slice(), None),
                (
                    "Range: bytes=2-4\r\nIf-Range: Sat, 01 Jan 2000 00:00:00 GMT\r\n",
                    200,
                    plaintext.as_slice(),
                    None,
                ),
                ("Range: bytes=99-\r\nIf-Range: \"old\"\r\n", 200, plaintext.as_slice(), None),
                ("Range: bits=2-4\r\nIf-Range: \"old\"\r\n", 200, plaintext.as_slice(), None),
                ("If-Range: \"old\"\r\n", 200, plaintext.as_slice(), None),
                ("Range: bits=2-4\r\n", 400, &[][..], None),
                ("Range: bytes=99-\r\n", 416, &[][..], Some("bytes */17")),
            ] {
                let request = request("GET", true, fields);
                let (status, headers, bytes) = local(&server, &request);
                assert_eq!(status, expected_status, "{fields}");
                assert_eq!(bytes, expected_bytes, "{fields}");
                assert!(
                    headers.contains(&format!("Content-Length: {}\r\n", expected_bytes.len()))
                );
                if let Some(range) = content_range {
                    assert!(headers.contains(&format!("Content-Range: {range}\r\n")));
                } else {
                    assert!(!headers.contains("Content-Range:"));
                }
                assert!(!headers.contains("ETag:") && !headers.contains("Last-Modified:"));
            }
            let conditional = "Range: bytes=2-4\r\nIf-Range: \"old\"\r\n";
            let (status, headers, bytes) = local(&server, &request("HEAD", true, conditional));
            assert_eq!(status, 200);
            assert!(bytes.is_empty() && headers.contains("Content-Length: 17\r\n"));
            assert!(!headers.contains("Content-Range:"));
            let (status, _, bytes) = local(&server, &request("GET", false, conditional));
            assert_eq!(status, 401);
            assert!(bytes.is_empty());

            let empty = StreamServer::bind(
                "127.0.0.1",
                0,
                Api::test_peer(address).unwrap(),
                source(address, 0),
                Some("synthetic-token".into()),
                false,
            )
            .unwrap();
            for (fields, expected_status) in [
                ("", 200),
                ("Range: bytes=0-\r\n", 416),
                ("Range: bytes=0-\r\nIf-Range: \"old\"\r\n", 200),
            ] {
                let request = request("GET", true, fields);
                let (status, headers, bytes) = local(&empty, &request);
                assert_eq!(status, expected_status);
                assert!(bytes.is_empty() && headers.contains("Content-Length: 0\r\n"));
                assert_eq!(headers.contains("Content-Range:"), status == 416);
            }
        },
    );
    let upstream: Vec<_> = calls
        .iter()
        .map(|request| request.headers["range"].as_str())
        .collect();
    assert_eq!(
        upstream,
        [
            "bytes=2-4",
            "bytes=0-16",
            "bytes=0-16",
            "bytes=0-16",
            "bytes=0-16",
            "bytes=0-16",
            "bytes=0-16",
        ]
    );
}

//! Bodyless stream requests accept every decimal representation of zero.
#![allow(clippy::unwrap_used)]

use std::{
    io::{Read, Write},
    net::{Shutdown, TcpStream},
    time::Duration,
};

use super::StreamServer;
use crate::{
    protocol::{
        api::Api,
        metadata::{DownloadSource, FileInfo},
        test_peer,
    },
    transfers::control::Control,
};

#[test]
fn decimal_zero_length_stream_requests_preserve_other_header_guards() {
    let ((), calls) = test_peer::with_peer(
        |_| panic!("bodyless zero-size fixture must not open upstream"),
        |address| {
            let server = StreamServer::bind(
                "127.0.0.1",
                0,
                Api::test_peer(address).unwrap(),
                FileInfo {
                    name: "empty.bin".into(),
                    size: 0,
                    raw_key: zeroize::Zeroizing::new(vec![0; 32]),
                    url: format!("https://testserver.com:{}/cdn", address.port()),
                    handle: "fixture".into(),
                    public_id: "fixture".into(),
                    source: DownloadSource::Public,
                },
                Some("synthetic-token".into()),
                false,
            )
            .unwrap();
            for (method, auth, header, status) in [
                ("GET", true, "", 200),
                ("GET", true, "Content-Length: 0\r\n", 200),
                ("GET", true, "Content-Length: 00\r\n", 200),
                ("HEAD", true, "Content-Length: 000000\r\n", 200),
                ("HEAD", true, "Content-Length: 1\r\n", 400),
                ("GET", true, "Content-Length: 001\r\n", 400),
                ("GET", true, "Content-Length: +0\r\n", 400),
                ("GET", true, "Content-Length: -0\r\n", 400),
                ("GET", true, "Content-Length: 0, 0\r\n", 400),
                ("GET", true, "Content-Length: ٠\r\n", 400),
                ("GET", true, "Content-Length: 0x0\r\n", 400),
                ("GET", true, "Content-Length: \r\n", 400),
                (
                    "GET",
                    true,
                    "Content-Length: 0\r\nContent-Length: 00\r\n",
                    400,
                ),
                (
                    "GET",
                    true,
                    "Content-Length: 00\r\nTransfer-Encoding: chunked\r\n",
                    400,
                ),
                ("GET", false, "Content-Length: 00\r\n", 401),
                ("POST", true, "Content-Length: 00\r\n", 405),
            ] {
                let auth_header = if auth {
                    "Authorization: Bearer synthetic-token\r\n"
                } else {
                    ""
                };
                let request =
                    format!("{method} / HTTP/1.1\r\nHost: localhost\r\n{auth_header}{header}\r\n");
                let mut client = TcpStream::connect_timeout(
                    &server.address().unwrap(),
                    Duration::from_secs(3),
                )
                .unwrap();
                client
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                client
                    .set_write_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let (mut accepted, _) =
                    test_peer::accept_ready(&server.listener, Duration::from_secs(3)).unwrap();
                client.write_all(request.as_bytes()).unwrap();
                client.shutdown(Shutdown::Write).unwrap();
                let _result = server.handle_with(&mut accepted, &Control::new(), |_| {
                    panic!("bodyless request must not open upstream")
                });
                accepted.shutdown(Shutdown::Both).unwrap();
                let mut response = String::new();
                client.read_to_string(&mut response).unwrap();
                assert!(
                    response.starts_with(&format!("HTTP/1.1 {status} ")),
                    "{method} {header:?}: {response}"
                );
            }
        },
    );
    assert!(calls.is_empty());
}

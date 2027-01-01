//! Keep local-only stream listeners tied to numeric loopback addresses.
#![allow(clippy::unwrap_used)]

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::time::Duration;

use super::{bind_listener, localhost_bind_addresses};
use crate::protocol::test_peer;

#[test]
fn localhost_binding_uses_only_numeric_loopback_addresses() {
    let expected = [
        SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 43210),
        SocketAddr::new(Ipv6Addr::LOCALHOST.into(), 43210),
    ];
    assert_eq!(localhost_bind_addresses(43210), expected);
    for host in ["localhost", "LOCALHOST", "127.0.0.1"] {
        let listener = bind_listener(host, 0, true).unwrap();
        let address = listener.local_addr().unwrap();
        assert!(address.ip().is_loopback(), "host={host}");
        let client = TcpStream::connect_timeout(&address, Duration::from_secs(3)).unwrap();
        let (accepted, peer) = test_peer::accept_ready(&listener, Duration::from_secs(3)).unwrap();
        assert!(peer.ip().is_loopback());
        assert_eq!(accepted.local_addr().unwrap(), address);
        drop(client);
    }
}

#[test]
fn unauthenticated_listener_rejects_nonlocal_host_before_binding() {
    // These refusals occur before name resolution or any listening socket.
    for host in ["0.0.0.0", "::", "192.0.2.10", "example.invalid"] {
        assert!(bind_listener(host, 0, true).is_err());
    }
}

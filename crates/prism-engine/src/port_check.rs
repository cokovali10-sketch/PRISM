//! Loopback-only local TCP port listener check (inspired by GoPortScan).
//! Strictly bound to `127.0.0.1` so it cannot be used as an external network scanner.

use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

/// Check whether `127.0.0.1:<port>` accepts a TCP connection within `timeout_ms`.
pub fn is_local_port_open(port: u16, timeout_ms: u64) -> bool {
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    TcpStream::connect_timeout(&addr, Duration::from_millis(timeout_ms.clamp(20, 2000))).is_ok()
}

/// Probe a list of local dev/service ports and return those currently listening.
pub fn scan_local_ports(ports: &[u16], timeout_ms: u64) -> Vec<u16> {
    ports
        .iter()
        .copied()
        .filter(|&p| is_local_port_open(p, timeout_ms))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn detects_bound_loopback_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(is_local_port_open(port, 200));
        drop(listener);
    }
}

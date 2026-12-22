//! TCP socket connection to a validator

use std::{
    io,
    net::{TcpStream, ToSocketAddrs},
    path::PathBuf,
    time::Duration,
};

use cometbft::node;
use cometbft_p2p::{IdentitySecret, PublicKey, SecretConnection};
use subtle::ConstantTimeEq;

use crate::{
    error::{Error, ErrorKind::*},
    key_utils,
    prelude::*,
};

/// Default timeout in seconds
const DEFAULT_TIMEOUT: u16 = 10;

/// Bound on connecting when `timeout = 0` turns off the I/O timeouts
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(DEFAULT_TIMEOUT as u64);

/// Read and write timeout for a configured `timeout`: 10 s when unset, none when 0
pub fn io_timeout(timeout: Option<u16>) -> Option<Duration> {
    match timeout.unwrap_or(DEFAULT_TIMEOUT) {
        0 => None,
        secs => Some(Duration::from_secs(secs.into())),
    }
}

/// Connect to the first address `host` resolves to that answers within `timeout`.
///
/// Trying every address matters for a name with both IPv6 and IPv4 records when only one of
/// them is reachable. Without a bound a black-holed address blocks for the kernel's SYN
/// timeout, about two minutes.
fn connect(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, Error> {
    let addrs = (host, port)
        .to_socket_addrs()
        .map_err(|e| format_err!(ConnectionError, "can't resolve {}:{}: {}", host, port, e))?;

    let mut last_error = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(socket) => return Ok(socket),
            Err(e) => {
                debug!("{}:{}: connecting to {} failed: {}", host, port, addr, e);
                last_error = Some(e);
            }
        }
    }

    let e = last_error.unwrap_or_else(|| io::Error::other("no addresses"));
    fail!(ConnectionError, "can't connect to {}:{}: {}", host, port, e)
}

/// Open a TCP socket connection encrypted with SecretConnection
pub fn open_secret_connection(
    host: &str,
    port: u16,
    identity_key_path: &Option<PathBuf>,
    peer_id: &Option<node::Id>,
    timeout: Option<u16>,
) -> Result<SecretConnection<TcpStream>, Error> {
    let identity_key_path = identity_key_path.as_ref().ok_or_else(|| {
        format_err!(
            ConfigError,
            "config error: no `secret_key` for validator: {}:{}",
            host,
            port
        )
    })?;

    let identity_key = IdentitySecret::from(key_utils::load_identity_key(identity_key_path)?);
    info!("KMS node ID: {}", PublicKey::from(&identity_key));

    let timeout = io_timeout(timeout);
    let socket = connect(host, port, timeout.unwrap_or(DEFAULT_CONNECT_TIMEOUT))?;
    socket.set_read_timeout(timeout)?;
    socket.set_write_timeout(timeout)?;

    let connection = match SecretConnection::new(socket, &identity_key) {
        Ok(conn) => conn,
        Err(error) => fail!(ProtocolError, format!("{error}")),
    };
    let actual_peer_id = connection.peer_public_key().peer_id();

    // TODO(tarcieri): move this into `SecretConnection::new`
    if let Some(expected_peer_id) = peer_id
        && expected_peer_id
            .as_bytes()
            .ct_eq(actual_peer_id.as_bytes())
            .unwrap_u8()
            == 0
    {
        fail!(
            VerificationError,
            "{}:{}: validator peer ID mismatch! (expected {}, got {})",
            host,
            port,
            expected_peer_id,
            actual_peer_id
        );
    }

    Ok(connection)
}

#[cfg(test)]
mod tests {
    use super::{connect, io_timeout};
    use std::{net::TcpListener, time::Duration};

    #[test]
    fn zero_turns_off_the_io_timeout() {
        assert_eq!(io_timeout(None), Some(Duration::from_secs(10)));
        assert_eq!(io_timeout(Some(3)), Some(Duration::from_secs(3)));
        assert_eq!(io_timeout(Some(0)), None);
    }

    #[test]
    fn connects_by_name_and_reports_failures() {
        // `localhost` often resolves to ::1 first; only the IPv4 address answers here
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        connect("localhost", port, Duration::from_secs(1)).unwrap();

        // Reserved by RFC 6761: never resolves
        let err = connect("vsign.invalid", port, Duration::from_secs(1)).unwrap_err();
        assert!(err.to_string().contains("can't resolve"), "{err}");
    }
}

//! Prove which user owns the server side of a loopback connection, before any byte is written to it.
//!
//! A port file can be old: its port can belong to another user now. The kernel's table of established
//! connections names the owner of the other end of this exact connection, also before that end accepts it.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(any(target_os = "macos", test))]
mod macos;
#[cfg(any(windows, test))]
mod windows;

use std::fmt;
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

#[cfg(windows)]
pub use windows::verify_lent;

const MAX_TCP_TABLE_BYTES: usize = 64 * 1024 * 1024;
const PEER_SCAN_TIMEOUT: Duration = Duration::from_secs(1);

/// The kernel's proof is missing, ambiguous, names another user or took too long.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerError;

impl fmt::Display for PeerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("connection peer refused")
    }
}

impl std::error::Error for PeerError {}

fn in_time(deadline: Instant) -> Result<(), PeerError> {
    if Instant::now() < deadline { Ok(()) } else { Err(PeerError) }
}

/// The ports of this end and the other end of an IPv4 connection between two 127.0.0.1 ends.
fn loopback_ports(connection: &TcpStream) -> Result<(u16, u16), PeerError> {
    let port = |address: SocketAddr| match address {
        SocketAddr::V4(address) if *address.ip() == Ipv4Addr::LOCALHOST => Ok(address.port()),
        _ => Err(PeerError),
    };
    let local = connection.local_addr().map_err(|_| PeerError)?;
    let remote = connection.peer_addr().map_err(|_| PeerError)?;
    Ok((port(local)?, port(remote)?))
}

/// Check an open connection; the caller keeps it for the handshake.
///
/// `uid` (Linux and macOS): the user that must own the server side, when it is not this process's user. A broker
/// in its own account checks a browser connection that the desktop user's CLI passed to it.
pub fn verify_peer(connection: &TcpStream, uid: Option<u32>) -> Result<(), PeerError> {
    let (local, remote) = loopback_ports(connection)?;
    let deadline = Instant::now() + PEER_SCAN_TIMEOUT;
    #[cfg(target_os = "linux")]
    on_linux(local, remote, uid.unwrap_or_else(crate::runtime::own_uid), deadline)?;
    #[cfg(target_os = "macos")]
    macos::verify(local, remote, uid.unwrap_or_else(crate::runtime::own_uid), deadline)?;
    #[cfg(windows)]
    {
        if uid.is_some() {
            return Err(PeerError);
        }
        windows::verify(local, remote, deadline)?;
    }
    in_time(deadline)
}

#[cfg(target_os = "linux")]
fn on_linux(local: u16, remote: u16, uid: u32, deadline: Instant) -> Result<(), PeerError> {
    if let Some(owner) = linux::owner(remote, local) {
        return if owner == uid { Ok(()) } else { Err(PeerError) };
    }
    // The kernel gives the table in parts. When connections open or close between two parts, a row can be missing,
    // so a table without a proof is read again. Each table must hold the whole proof.
    const READS: usize = 3;
    let read = |_| {
        let table = std::fs::File::open("/proc/self/net/tcp").map_err(|_| PeerError)?;
        linux_table(std::io::BufReader::new(table), local, remote, uid, deadline, MAX_TCP_TABLE_BYTES)
    };
    (0..READS).map(read).find(Result::is_ok).unwrap_or(Err(PeerError))
}

/// An established row whose own end is the server side, and this user owns it. The kernel can name one connection
/// several times. Then each of these rows must name the user.
#[cfg(target_os = "linux")]
fn linux_table(
    mut table: impl std::io::BufRead,
    local: u16,
    remote: u16,
    uid: u32,
    deadline: Instant,
    limit: usize,
) -> Result<(), PeerError> {
    use std::io::{BufRead, Read};
    const LINE: u64 = 1024;

    // The kernel prints the address as one number in its own byte order.
    let address = u32::from_ne_bytes(Ipv4Addr::LOCALHOST.octets());
    let (server, client) = (format!("{address:08X}:{remote:04X}"), format!("{address:08X}:{local:04X}"));
    let (mut found, mut consumed, mut line) = (false, 0, Vec::new());
    loop {
        line.clear();
        (&mut table).take(LINE + 1).read_until(b'\n', &mut line).map_err(|_| PeerError)?;
        consumed += line.len();
        if line.len() as u64 > LINE || consumed > limit {
            return Err(PeerError);
        }
        in_time(deadline)?;
        if line.is_empty() {
            break;
        }
        // Other connections fill almost the whole table, and the time is short on a busy computer.
        let mut fields = line.split(|c| c.is_ascii_whitespace()).filter(|field| !field.is_empty()).skip(1);
        let row = [server.as_bytes(), client.as_bytes(), b"01"];
        if row.iter().all(|&expected| fields.next() == Some(expected)) {
            let owner = fields.nth(3).and_then(|owner| std::str::from_utf8(owner).ok()?.parse::<u32>().ok());
            if owner != Some(uid) {
                return Err(PeerError);
            }
            found = true;
        }
    }
    if found { Ok(()) } else { Err(PeerError) }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use super::*;
    use crate::runtime::own_uid;
    use std::net::{TcpListener, UdpSocket};

    #[cfg(target_os = "linux")]
    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }

    #[test]
    fn the_owner_is_verified_before_the_server_accepts() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        verify_peer(&client, None).unwrap();
        verify_peer(&client, Some(own_uid())).unwrap();
        assert_eq!(verify_peer(&client, Some(own_uid() + 1)), Err(PeerError));
        let (server, _) = listener.accept().unwrap();
        verify_peer(&client, None).unwrap();
        drop(server);
        drop(UdpSocket::bind("127.0.0.1:0").unwrap());
    }

    #[test]
    fn only_two_ipv4_loopback_ends_pass() {
        for address in ["127.0.0.2:0", "[::1]:0"] {
            let Ok(listener) = TcpListener::bind(address) else { continue };
            let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            assert_eq!(verify_peer(&client, None), Err(PeerError), "{address}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_missing_or_untrusted_kernel_row_refuses() {
        use std::io::Cursor;
        let uid = own_uid();
        let loopback = format!("{:08X}", u32::from_ne_bytes([127, 0, 0, 1]));
        let (server, client) = (format!("{loopback}:3039"), format!("{loopback}:D431"));
        let row = format!("0: {server} {client} 01 0:0 0:0 0 {uid} 0 1\n");
        let check = |table: String, limit| {
            linux_table(Cursor::new(table.into_bytes()), 54321, 12345, uid, soon(), limit)
        };
        check(format!("  sl  local_address\n{row}"), MAX_TCP_TABLE_BYTES).unwrap();
        check(row.repeat(2), MAX_TCP_TABLE_BYTES).unwrap();
        let owner = format!(" {uid} 0 1");
        let other = row.replace(&owner, &format!(" {} 0 1", uid + 1));
        for table in [
            String::new(),
            row.clone() + &other,
            other.clone() + &row,
            other,
            row.replace(&owner, " unknown 0 1"),
            row.replace(&client, "00000000:0000").replace(" 01 ", " 0A "),
            format!("0: {client} {server} 01 0:0 0:0 0 {uid} 0 1\n"),
            format!("0: {server} {client} 01\n"),
            row.clone() + &"x".repeat(1025),
        ] {
            assert_eq!(check(table.clone(), MAX_TCP_TABLE_BYTES), Err(PeerError), "{table}");
        }
        let long = row.clone() + &"header\n".repeat(16384);
        check(long.clone(), long.len()).unwrap();
        assert_eq!(check(long.clone(), long.len() - 1), Err(PeerError));
        let late = Instant::now();
        assert_eq!(linux_table(Cursor::new(row), 54321, 12345, uid, late, 4096), Err(PeerError));
    }
}

//! Prove which user owns the server side of a loopback connection, before any byte is written to it.
//!
//! A port file can be old: its port can belong to another user now. The kernel names the owner of the other end of this
//! exact connection. Linux does so only after a process has accepted the connection.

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
#[cfg(not(target_os = "linux"))]
const PEER_SCAN_TIMEOUT: Duration = Duration::from_secs(1);
/// With the time for the other end to accept, as long as a browser has for the handshake after it.
#[cfg(target_os = "linux")]
const PEER_SCAN_TIMEOUT: Duration = Duration::from_secs(2);
/// An adb server opens its port first. When a phone is not ready, it accepts up to 3 seconds later.
const ADB_TIMEOUT: Duration = Duration::from_secs(4);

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
    verify_within(connection, uid, PEER_SCAN_TIMEOUT)
}

/// This process's user owns the adb server at the other end.
pub fn is_own_adb(connection: &TcpStream) -> bool {
    verify_within(connection, None, ADB_TIMEOUT).is_ok()
}

fn verify_within(connection: &TcpStream, uid: Option<u32>, limit: Duration) -> Result<(), PeerError> {
    let (local, remote) = loopback_ports(connection)?;
    let deadline = Instant::now() + limit;
    #[cfg(target_os = "linux")]
    on_linux(
        uid.unwrap_or_else(crate::runtime::own_uid),
        linux::no_number(),
        deadline,
        || linux::ask(local, remote),
        || {
            let table = std::fs::File::open("/proc/self/net/tcp").map_err(|_| PeerError)?;
            linux_table(std::io::BufReader::new(table), local, remote, deadline, MAX_TCP_TABLE_BYTES)
        },
    )?;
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

/// `ask` asks for the one connection. Without an answer, `read` looks in the table of all connections. `no_number`
/// stands for each user that has no number in the user namespace of this process, so it is no proof.
#[cfg(target_os = "linux")]
fn on_linux(
    uid: u32,
    no_number: u32,
    deadline: Instant,
    mut ask: impl FnMut() -> Option<linux::Server>,
    mut read: impl FnMut() -> Result<linux::Server, PeerError>,
) -> Result<(), PeerError> {
    if uid == no_number {
        return Err(PeerError);
    }
    // The kernel gives the table in parts. When connections open or close between two parts, a row can be missing,
    // so a table without the connection is read again, at most this often in a row. Rows of two tables are never put
    // together.
    const READS: usize = 3;
    // The time until the next look at a connection that no process has accepted. Most servers accept at once.
    const LONGEST_PAUSE: Duration = Duration::from_millis(1);
    let mut pause = Duration::from_micros(20);
    let (mut reads, mut last) = (0, None);
    loop {
        let server = match ask().map_or_else(&mut read, Ok) {
            Ok(server) => server,
            Err(_) if reads + 1 < READS => {
                reads += 1;
                continue;
            }
            Err(error) => return Err(error),
        };
        reads = 0;
        match server.owner() {
            // The kernel can look at the owner first and then at the file number. A process can accept between the
            // two, and then the answer has the new file number with the earlier owner. So an owner counts at the second
            // equal answer, which the kernel began after the accept.
            Some(_) if last != Some(server) => last = Some(server),
            Some(owner) => return if owner == uid { Ok(()) } else { Err(PeerError) },
            None => {
                std::thread::sleep(pause);
                pause = LONGEST_PAUSE.min(pause * 2);
            }
        }
        in_time(deadline)?;
    }
}

/// The established row whose own end is the server side. The kernel can name one connection several times. Then each of
/// these rows must name the same user.
#[cfg(target_os = "linux")]
fn linux_table(
    mut table: impl std::io::BufRead,
    local: u16,
    remote: u16,
    deadline: Instant,
    limit: usize,
) -> Result<linux::Server, PeerError> {
    use std::io::{BufRead, Read};
    const LINE: u64 = 1024;

    // The kernel prints the address as one number in its own byte order.
    let address = u32::from_ne_bytes(Ipv4Addr::LOCALHOST.octets());
    let (server, client) = (format!("{address:08X}:{remote:04X}"), format!("{address:08X}:{local:04X}"));
    let (mut found, mut consumed, mut line) = (None::<linux::Server>, 0, Vec::new());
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
            let mut number = |place| std::str::from_utf8(fields.nth(place)?).ok()?.parse::<u64>().ok();
            let uid = number(3).and_then(|uid| u32::try_from(uid).ok()).ok_or(PeerError)?;
            let server = linux::Server { uid, inode: number(1).ok_or(PeerError)? };
            // A process can accept the connection between two of its rows.
            let before = found.filter(|found| found.owner().is_some());
            if before.is_some_and(|before| server.owner() != before.owner()) {
                return Err(PeerError);
            }
            found = Some(server);
        }
    }
    found.ok_or(PeerError)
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
    fn the_owner_of_the_server_is_verified() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let server = std::thread::spawn(move || {
            // The check can begin before the server accepts.
            std::thread::sleep(Duration::from_millis(20));
            listener.accept().unwrap().0
        });
        verify_peer(&client, None).unwrap();
        let server = server.join().unwrap();
        verify_peer(&client, None).unwrap();
        verify_peer(&client, Some(own_uid())).unwrap();
        assert_eq!(verify_peer(&client, Some(own_uid() + 1)), Err(PeerError));
        drop(server);
        drop(UdpSocket::bind("127.0.0.1:0").unwrap());
    }

    #[test]
    fn an_adb_server_can_accept_later_than_a_browser() {
        let limit = PEER_SCAN_TIMEOUT + Duration::from_millis(100);
        assert!(ADB_TIMEOUT > limit);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let server = std::thread::spawn(move || {
            std::thread::sleep(limit);
            listener.accept().unwrap().0
        });
        assert!(is_own_adb(&client));
        drop(server.join().unwrap());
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
    fn a_connection_that_is_not_accepted_is_asked_for_again() {
        let server = |uid, inode| linux::Server { uid, inode };
        let check = |uid, answers: &[Option<linux::Server>], rows: &[Result<linux::Server, PeerError>]| {
            let (mut answers, mut rows) = (answers.iter().copied(), rows.iter().copied());
            on_linux(uid, 99, soon(), || answers.next().unwrap(), || rows.next().unwrap())
        };
        // Before the accept the kernel names root (with any number in a user namespace) or the maker of the listener,
        // and it can still do so in the answer during the accept.
        let accepted = Some(server(1001, 5));
        for earlier in [0, 1000, 1001] {
            let (waits, during) = (Some(server(earlier, 0)), Some(server(earlier, 5)));
            for answers in [&[waits, waits, accepted, accepted][..], &[waits, during, accepted, accepted]] {
                check(1001, answers, &[]).unwrap();
                for other in [0, 1000, 65534] {
                    assert_eq!(check(other, answers, &[]), Err(PeerError), "{earlier} {other}");
                }
            }
        }
        let root = Some(server(0, 5));
        check(0, &[Some(server(0, 0)), root, root], &[]).unwrap();
        let unknown = Some(server(99, 5));
        assert_eq!(check(99, &[unknown, unknown], &[]), Err(PeerError));
        // Without an answer the table decides, by the same rule.
        let (missing, early, found) = (Err(PeerError), Ok(server(0, 0)), Ok(server(1000, 5)));
        check(1000, &[None; 3], &[early, found, found]).unwrap();
        check(1000, &[None, Some(server(1000, 5))], &[found]).unwrap();
        check(1000, &[None; 4], &[missing, missing, found, found]).unwrap();
        assert_eq!(check(1000, &[None; 3], &[Err(PeerError); 3]), Err(PeerError));
        let slow = [missing, early, missing, early, missing, missing, found, missing, found];
        check(1000, &[None; 9], &slow).unwrap();
        // A server that never accepts.
        let end = Instant::now() + Duration::from_millis(5);
        assert_eq!(on_linux(1000, 99, end, || Some(server(1000, 0)), || unreachable!()), Err(PeerError));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_table_names_the_same_server_as_the_kernel() {
        use std::os::fd::AsFd;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (accepted, _) = listener.accept().unwrap();
        let inode = rustix::fs::fstat(accepted.as_fd()).unwrap().st_ino;
        let (local, remote) = loopback_ports(&client).unwrap();
        let read = || {
            let table = std::fs::File::open("/proc/self/net/tcp").unwrap();
            linux_table(std::io::BufReader::new(table), local, remote, soon(), MAX_TCP_TABLE_BYTES).ok()
        };
        assert_eq!((0..100).find_map(|_| read()), Some(linux::Server { uid: own_uid(), inode }));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_missing_or_untrusted_kernel_row_refuses() {
        use std::io::Cursor;
        let uid = own_uid();
        let loopback = format!("{:08X}", u32::from_ne_bytes([127, 0, 0, 1]));
        let (server, client) = (format!("{loopback}:3039"), format!("{loopback}:D431"));
        let row = format!("0: {server} {client} 01 0:0 0:0 0 {uid} 0 1\n");
        let check =
            |table: String, limit| linux_table(Cursor::new(table.into_bytes()), 54321, 12345, soon(), limit);
        let found = Ok(linux::Server { uid, inode: 1 });
        assert_eq!(check(format!("  sl  local_address\n{row}"), MAX_TCP_TABLE_BYTES), found);
        assert_eq!(check(row.repeat(2), MAX_TCP_TABLE_BYTES), found);
        let waits = row.replace(&format!(" {uid} 0 1"), " 0 0 0");
        assert_eq!(check(waits.clone(), MAX_TCP_TABLE_BYTES), Ok(linux::Server { uid: 0, inode: 0 }));
        assert_eq!(check(waits + &row, MAX_TCP_TABLE_BYTES), found);
        let owner = format!(" {uid} 0 1");
        let other = row.replace(&owner, &format!(" {} 0 1", uid + 1));
        for table in [
            String::new(),
            row.clone() + &other,
            other + &row,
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
        assert_eq!(linux_table(Cursor::new(row), 54321, 12345, late, 4096), Err(PeerError));
    }
}

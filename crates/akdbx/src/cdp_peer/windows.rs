//! Windows: the table of IPv4 connections names the process that owns each end.

use super::{PeerError, in_time};
#[cfg(windows)]
use std::net::TcpStream;
use std::time::Instant;

const ESTABLISHED: u32 = 5;

/// One row of the table, as the system stores it: addresses and ports are in network byte order.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct Row {
    pub state: u32,
    pub local_address: u32,
    pub local_port: u32,
    pub remote_address: u32,
    pub remote_port: u32,
    pub pid: u32,
}

/// The table needs `GetExtendedTcpTable`, which this build does not call: every peer is refused.
#[cfg(windows)]
fn tcp_rows(_deadline: Instant) -> Result<Vec<Row>, PeerError> {
    Err(PeerError)
}

/// The one process that owns the server side of this exact connection.
pub fn server_pid(server: u16, client: u16, rows: &[Row], deadline: Instant) -> Result<u32, PeerError> {
    let loopback = u32::from_le_bytes([127, 0, 0, 1]);
    let port = |value: u32| (value as u16).swap_bytes(); // The low 16 bits, in network byte order.
    let mut owner = None;
    for (index, row) in rows.iter().enumerate() {
        if index % 1024 == 0 {
            in_time(deadline)?;
        }
        if row.state == ESTABLISHED
            && row.local_address == loopback
            && row.remote_address == loopback
            && port(row.local_port) == server
            && port(row.remote_port) == client
        {
            if owner.is_some() || row.pid <= 4 {
                return Err(PeerError);
            }
            owner = Some(row.pid);
        }
    }
    owner.ok_or(PeerError)
}

/// The process must have this user, session and integrity level. This build cannot open it, so it refuses.
#[cfg(windows)]
pub fn verify(local: u16, remote: u16, deadline: Instant) -> Result<(), PeerError> {
    server_pid(remote, local, &tcp_rows(deadline)?, deadline)?;
    Err(PeerError)
}

/// Check a socket that the desktop user's CLI lent to a broker in its own account.
///
/// The broker account may not open that user's processes, so the CLI checked the owner of the server side. Here:
/// both ends are 127.0.0.1, with exactly one established server side that is not the System process.
#[cfg(windows)]
pub fn verify_lent(connection: &TcpStream) -> Result<(), PeerError> {
    let (local, remote) = super::loopback_ports(connection)?;
    let deadline = Instant::now() + super::PEER_SCAN_TIMEOUT;
    server_pid(remote, local, &tcp_rows(deadline)?, deadline)?;
    in_time(deadline)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn row(local: u16, remote: u16, pid: u32) -> Row {
        let address = u32::from_le_bytes([127, 0, 0, 1]);
        let port = |value: u16| u32::from(value.swap_bytes()) | 0xabcd_0000;
        Row {
            state: ESTABLISHED,
            local_address: address,
            local_port: port(local),
            remote_address: address,
            remote_port: port(remote),
            pid,
        }
    }

    #[test]
    fn one_exact_row_names_the_process() {
        let find = |rows: &[Row]| server_pid(9222, 50000, rows, Instant::now() + Duration::from_secs(5));
        let mut rows = vec![row(1, 2, 77); 5000];
        for index in [0, 2500, 4999] {
            rows[index] = row(9222, 50000, 1234);
            assert_eq!(find(&rows), Ok(1234));
            rows[index] = row(50000, 9222, 99);
        }
        assert_eq!(find(&rows), Err(PeerError));
        let good = row(9222, 50000, 1234);
        assert_eq!(find(&[good, good]), Err(PeerError));
        assert_eq!(find(&[row(9222, 50000, 4)]), Err(PeerError));
        assert_eq!(find(&[Row { state: 2, ..good }]), Err(PeerError));
        assert_eq!(find(&[Row { local_address: 0, ..good }]), Err(PeerError));
        assert_eq!(server_pid(9222, 50000, &[good], Instant::now()), Err(PeerError));
    }
}

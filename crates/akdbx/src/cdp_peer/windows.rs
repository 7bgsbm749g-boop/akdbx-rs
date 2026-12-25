//! Windows: the table of IPv4 connections names the process that owns each end.

use super::{PeerError, in_time};
#[cfg(windows)]
use std::net::TcpStream;
use std::time::Instant;

const ESTABLISHED: u32 = 5;

/// One row of the table. The addresses and ports are in network byte order, as the system stores them.
#[derive(Clone, Copy, Debug)]
pub struct Row {
    pub state: u32,
    pub local_address: u32,
    pub local_port: u32,
    pub remote_address: u32,
    pub remote_port: u32,
    pub pid: u32,
}

/// The table of IPv4 connections. It can grow between the calls, so the read is tried again a few times.
#[cfg(windows)]
fn tcp_rows(deadline: Instant) -> Result<Vec<Row>, PeerError> {
    use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
    use windows::Win32::NetworkManagement::IpHelper::{GetExtendedTcpTable, TCP_TABLE_OWNER_PID_CONNECTIONS};
    use windows::Win32::Networking::WinSock::AF_INET;

    const NUMBER: usize = size_of::<u32>();
    const ROW: usize = size_of::<Row>() / NUMBER;
    let mut size = 0_u32;
    for _ in 0..8 {
        in_time(deadline)?;
        if size as usize > super::MAX_TCP_TABLE_BYTES {
            return Err(PeerError);
        }
        // Numbers and not bytes, so that the rows are aligned.
        let mut table = vec![0_u32; (size as usize).div_ceil(NUMBER).max(1)];
        size = (table.len() * NUMBER) as u32;
        // SAFETY: `size` is the size of the buffer in bytes, and the system writes no more than that.
        let status = unsafe {
            GetExtendedTcpTable(
                Some(table.as_mut_ptr().cast()),
                &mut size,
                false,
                AF_INET.0.into(),
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            )
        };
        if status == ERROR_INSUFFICIENT_BUFFER.0 {
            continue;
        }
        let (count, rows) = table.split_first().ok_or(PeerError)?;
        let (rows, _) = rows.as_chunks::<ROW>();
        if status != NO_ERROR.0 || *count as usize > rows.len() {
            return Err(PeerError);
        }
        let row = |&[state, local_address, local_port, remote_address, remote_port, pid]: &[u32; ROW]| Row {
            state,
            local_address,
            local_port,
            remote_address,
            remote_port,
            pid,
        };
        return Ok(rows[..*count as usize].iter().map(row).collect());
    }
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

/// The process at the server side must have this user, logon session and integrity level.
#[cfg(windows)]
pub fn verify(local: u16, remote: u16, deadline: Instant) -> Result<(), PeerError> {
    let pid = server_pid(remote, local, &tcp_rows(deadline)?, deadline)?;
    // The open process keeps its number in use while the table is read again.
    let process = crate::windows::process::Process::verify(pid).map_err(|_| PeerError)?;
    process.require_same_integrity().map_err(|_| PeerError)?;
    if server_pid(remote, local, &tcp_rows(deadline)?, deadline)? != pid {
        return Err(PeerError);
    }
    Ok(())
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

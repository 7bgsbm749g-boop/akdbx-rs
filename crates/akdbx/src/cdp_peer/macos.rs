//! macOS: the table of TCP connections names the user of each socket.
//!
//! The kernel holds the socket lock while it copies both the addresses and the socket's user. No look-up of a
//! process and no accept is needed.

use super::{PeerError, in_time};
use std::time::Instant;

// XNU bsd/netinet/{in_pcb,tcp_var}.h and bsd/sys/socketvar.h, pack(4): fixed xtcpcb64 records between two xinpgen
// records. Any other layout refuses before an owner field is read.
const GENERATION: usize = 24;
const RECORD: usize = 472;
const LOOPBACK: [u8; 4] = [127, 0, 0, 1];

#[cfg(target_os = "macos")]
pub fn verify(local: u16, remote: u16, uid: u32, deadline: Instant) -> Result<(), PeerError> {
    use super::MAX_TCP_TABLE_BYTES;
    let read = |data: Option<&mut Vec<u8>>| -> Result<usize, PeerError> {
        let (pointer, mut size) = match data {
            Some(data) => (data.as_mut_ptr().cast(), data.len()),
            None => (std::ptr::null_mut(), 0),
        };
        // SAFETY: the name ends with a zero byte, and `size` is the size of the buffer behind `pointer`.
        let status = unsafe {
            libc::sysctlbyname(
                c"net.inet.tcp.pcblist64".as_ptr(),
                pointer,
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        if status == 0 && (48..=MAX_TCP_TABLE_BYTES).contains(&size) { Ok(size) } else { Err(PeerError) }
    };
    let mut data = vec![0; read(None)?];
    in_time(deadline)?;
    let size = read(Some(&mut data))?;
    rows(data.get(..size).ok_or(PeerError)?, local, remote, uid, deadline)
}

fn number(data: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(data.get(offset..offset + 4)?.try_into().ok()?))
}

/// Exactly one established IPv4 loopback row for the server side of this connection, and `uid` owns it.
pub fn rows(data: &[u8], local: u16, remote: u16, uid: u32, deadline: Instant) -> Result<(), PeerError> {
    let end = data.len().checked_sub(GENERATION).ok_or(PeerError)?;
    if end < GENERATION
        || !(end - GENERATION).is_multiple_of(RECORD)
        || number(data, 0) != Some(GENERATION as u32)
        || number(data, end) != Some(GENERATION as u32)
    {
        return Err(PeerError);
    }
    let mut ports = [0; 4]; // The foreign port, then the row's own.
    ports[..2].copy_from_slice(&local.to_be_bytes());
    ports[2..].copy_from_slice(&remote.to_be_bytes());
    let mut matches = 0;
    for row in data[GENERATION..end].as_chunks::<RECORD>().0 {
        in_time(deadline)?;
        if number(row, 0) != Some(RECORD as u32) {
            return Err(PeerError);
        }
        const IPV4: u8 = 1;
        const ESTABLISHED: u32 = 4;
        if row[20..24] != ports
            || row[96] & IPV4 == 0
            || row[112..116] != LOOPBACK
            || row[128..132] != LOOPBACK
            || number(row, 292) != Some(ESTABLISHED)
        {
            continue;
        }
        // xsocket64 starts at byte 148: check its length, type, protocol and family before its last member, the
        // user.
        const STREAM: u16 = 1;
        const TCP: u32 = 6;
        const INET: u32 = 2;
        if number(row, 148) != Some(108)
            || u16::from_ne_bytes([row[160], row[161]]) != STREAM
            || number(row, 176) != Some(TCP)
            || number(row, 180) != Some(INET)
            || number(row, 252) != Some(uid)
        {
            return Err(PeerError);
        }
        matches += 1;
    }
    if matches == 1 { Ok(()) } else { Err(PeerError) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn record(local: u16, remote: u16, uid: u32) -> Vec<u8> {
        let mut row = vec![0; RECORD];
        let mut put = |offset: usize, data: &[u8]| row[offset..offset + data.len()].copy_from_slice(data);
        put(0, &(RECORD as u32).to_ne_bytes());
        put(20, &local.to_be_bytes());
        put(22, &remote.to_be_bytes());
        put(96, &[1]);
        put(112, &LOOPBACK);
        put(128, &LOOPBACK);
        put(148, &108u32.to_ne_bytes());
        put(160, &1u16.to_ne_bytes());
        put(176, &6u32.to_ne_bytes());
        put(180, &2u32.to_ne_bytes());
        put(252, &uid.to_ne_bytes());
        put(292, &4u32.to_ne_bytes());
        row
    }

    fn table(records: &[Vec<u8>]) -> Vec<u8> {
        let mut bracket = vec![0; GENERATION];
        bracket[..4].copy_from_slice(&(GENERATION as u32).to_ne_bytes());
        [bracket.clone(), records.concat(), bracket].concat()
    }

    #[test]
    fn one_exact_row_of_the_user_passes() {
        let check = |data: &[u8]| rows(data, 54321, 12345, 501, Instant::now() + Duration::from_secs(5));
        let good = record(54321, 12345, 501);
        check(&table(&[record(1, 2, 7), good.clone(), record(12345, 54321, 501)])).unwrap();
        let changed = |offset: usize, value: u8| {
            let mut row = good.clone();
            row[offset] = value;
            table(&[row])
        };
        for data in [
            table(&[]),
            table(&[good.clone(), good.clone()]),
            table(&[record(54321, 12345, 502)]),
            changed(96, 2),
            changed(112, 10),
            changed(292, 5),
            changed(148, 9),
            changed(160, 2),
            changed(0, 1),
            table(std::slice::from_ref(&good))[..500].to_vec(),
            vec![0; 10],
            Vec::new(),
        ] {
            assert_eq!(check(&data), Err(PeerError));
        }
        assert_eq!(rows(&table(&[good]), 54321, 12345, 501, Instant::now()), Err(PeerError));
    }
}

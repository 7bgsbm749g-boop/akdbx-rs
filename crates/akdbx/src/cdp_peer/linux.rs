//! Ask the kernel who owns the server side of one connection. The table of all connections takes milliseconds to read
//! on a busy computer, and it can miss a connection or name it twice.

use rustix::net::netlink::{self, SocketAddrNetlink};
use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, recvfrom, sendto, socket_with,
};
use std::net::Ipv4Addr;

/// `SOCK_DIAG_BY_FAMILY`, the kind of the question and of its answer.
const BY_FAMILY: u16 = 20;
const REQUEST_FLAG: u16 = 1;
const FAMILY_IPV4: u8 = 2;
const PROTOCOL_TCP: u8 = 6;
const ESTABLISHED: u8 = 1;
/// `struct nlmsghdr`.
const HEADER: usize = 16;
/// The place of `struct inet_diag_sockid` after the header, in the question and in the answer.
const QUESTION_ENDS: usize = HEADER + 8;
const ANSWER_ENDS: usize = HEADER + 4;
/// The ports and addresses in `struct inet_diag_sockid`, and the whole of it with the interface and the cookie.
const ENDS: usize = 36;
const IDENTITY: usize = 48;
/// The place of the owner: three other numbers are before it.
const OWNER: usize = ANSWER_ENDS + IDENTITY + 12;

/// Both ends of the connection, seen from the server.
fn ends(server: u16, client: u16) -> [u8; ENDS] {
    let mut ends = [0; ENDS];
    ends[..2].copy_from_slice(&server.to_be_bytes());
    ends[2..4].copy_from_slice(&client.to_be_bytes());
    ends[4..8].copy_from_slice(&Ipv4Addr::LOCALHOST.octets());
    ends[20..24].copy_from_slice(&Ipv4Addr::LOCALHOST.octets());
    ends
}

fn question(server: u16, client: u16) -> [u8; QUESTION_ENDS + IDENTITY] {
    let mut question = [0; QUESTION_ENDS + IDENTITY];
    let length = question.len() as u32;
    question[..4].copy_from_slice(&length.to_ne_bytes());
    question[4..6].copy_from_slice(&BY_FAMILY.to_ne_bytes());
    question[6..8].copy_from_slice(&REQUEST_FLAG.to_ne_bytes());
    question[HEADER..HEADER + 2].copy_from_slice(&[FAMILY_IPV4, PROTOCOL_TCP]);
    // Every state. The answer names the state.
    question[HEADER + 4..QUESTION_ENDS].fill(0xFF);
    question[QUESTION_ENDS..QUESTION_ENDS + ENDS].copy_from_slice(&ends(server, client));
    // No cookie: the ends name the connection.
    question[QUESTION_ENDS + 40..].fill(0xFF);
    question
}

/// The owner in an answer about exactly this established connection.
fn owner_in(answer: &[u8], server: u16, client: u16) -> Option<u32> {
    let kind = u16::from_ne_bytes(*answer.get(4..)?.first_chunk()?);
    let state = answer.get(HEADER..HEADER + 2)?;
    let asked = answer.get(ANSWER_ENDS..ANSWER_ENDS + ENDS)? == ends(server, client);
    let owner = u32::from_ne_bytes(*answer.get(OWNER..)?.first_chunk()?);
    (kind == BY_FAMILY && state == [FAMILY_IPV4, ESTABLISHED] && asked).then_some(owner)
}

/// The user that owns the server side of an established connection between two 127.0.0.1 ends. `None` when the kernel
/// does not know the connection or does not answer such questions.
pub fn owner(server: u16, client: u16) -> Option<u32> {
    let flags = SocketFlags::CLOEXEC;
    let protocol = Some(netlink::SOCK_DIAG);
    let socket = socket_with(AddressFamily::NETLINK, SocketType::DGRAM, flags, protocol).ok()?;
    let kernel = SocketAddrNetlink::new(0, 0);
    sendto(&socket, &question(server, client), SendFlags::empty(), &kernel).ok()?;
    // The kernel answers before `sendto` returns.
    let mut answer = [0; 512];
    let (length, _, sender) = recvfrom(&socket, &mut answer[..], RecvFlags::DONTWAIT).ok()?;
    // Another process cannot have the address of the kernel.
    let from_kernel = SocketAddrNetlink::try_from(sender?).is_ok_and(|sender| sender.pid() == kernel.pid());
    if from_kernel { owner_in(answer.get(..length)?, server, client) } else { None }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::own_uid;
    use std::net::{TcpListener, TcpStream};

    #[test]
    fn the_kernel_names_the_owner_of_one_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = listener.local_addr().unwrap().port();
        let connection = TcpStream::connect(("127.0.0.1", server)).unwrap();
        let client = connection.local_addr().unwrap().port();
        // Some sandboxes do not allow the question.
        if socket_with(
            AddressFamily::NETLINK,
            SocketType::DGRAM,
            SocketFlags::CLOEXEC,
            Some(netlink::SOCK_DIAG),
        )
        .is_err()
        {
            return;
        }
        assert_eq!(owner(server, client), Some(own_uid()));
        let (accepted, _) = listener.accept().unwrap();
        assert_eq!(owner(server, client), Some(own_uid()));
        // For other ends the kernel can name the socket that waits for connections.
        assert_eq!(owner(server, 1), None);
        assert_eq!(owner(1, client), None);
        // An end that is closing is no proof.
        drop(accepted);
        assert_eq!(owner(server, client), None);
    }

    #[test]
    fn only_the_answer_to_the_question_counts() {
        let mut answer = vec![0; OWNER + 8];
        answer[4..6].copy_from_slice(&BY_FAMILY.to_ne_bytes());
        answer[HEADER..HEADER + 2].copy_from_slice(&[FAMILY_IPV4, ESTABLISHED]);
        answer[ANSWER_ENDS..ANSWER_ENDS + ENDS].copy_from_slice(&ends(9222, 40000));
        answer[OWNER..OWNER + 4].copy_from_slice(&1234u32.to_ne_bytes());
        assert_eq!(owner_in(&answer, 9222, 40000), Some(1234));
        assert_eq!(owner_in(&answer, 40000, 9222), None);
        for place in [4, HEADER, HEADER + 1, ANSWER_ENDS, ANSWER_ENDS + 3, ANSWER_ENDS + 4, ANSWER_ENDS + 23]
        {
            let mut other = answer.clone();
            other[place] ^= 3;
            assert_eq!(owner_in(&other, 9222, 40000), None, "{place}");
        }
        for length in 0..OWNER + 4 {
            assert_eq!(owner_in(&answer[..length], 9222, 40000), None, "{length}");
        }
    }
}

//! Ask the kernel for the server side of one connection. The table of all connections takes milliseconds to read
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

/// The number of each user that has none in the user namespace of this process.
pub fn no_number() -> u32 {
    number_in(&std::fs::read_to_string("/proc/sys/kernel/overflowuid").unwrap_or_default())
}

/// The number in the text of the kernel, or its default without one: some services cannot see the file.
fn number_in(text: &str) -> u32 {
    const DEFAULT: u32 = 65534;
    text.trim().parse().unwrap_or(DEFAULT)
}

/// The server side of a connection: its owner, and its file number, which is 0 until a process accepts the connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Server {
    pub uid: u32,
    pub inode: u64,
}

impl Server {
    /// The owner. `None` until a process accepts the connection: until then the kernel names root, or from Linux 6.17
    /// the user who made the listening socket. The process that accepts can belong to another user.
    pub fn owner(self) -> Option<u32> {
        (self.inode != 0).then_some(self.uid)
    }
}

/// The server in an answer about exactly this established connection.
fn server_in(answer: &[u8], server: u16, client: u16) -> Option<Server> {
    let kind = u16::from_ne_bytes(*answer.get(4..)?.first_chunk()?);
    let state = answer.get(HEADER..HEADER + 2)?;
    let asked = answer.get(ANSWER_ENDS..ANSWER_ENDS + ENDS)? == ends(server, client);
    let uid = u32::from_ne_bytes(*answer.get(OWNER..)?.first_chunk()?);
    let inode = u32::from_ne_bytes(*answer.get(OWNER + 4..)?.first_chunk()?).into();
    let is_answer = kind == BY_FAMILY && state == [FAMILY_IPV4, ESTABLISHED] && asked;
    is_answer.then_some(Server { uid, inode })
}

/// The server side of an established connection between two 127.0.0.1 ends. `local` is the port of the client, and
/// `remote` the one of the server. `None` when the kernel does not know the connection or does not answer such
/// questions.
pub fn ask(local: u16, remote: u16) -> Option<Server> {
    let flags = SocketFlags::CLOEXEC;
    let protocol = Some(netlink::SOCK_DIAG);
    let socket = socket_with(AddressFamily::NETLINK, SocketType::DGRAM, flags, protocol).ok()?;
    let kernel = SocketAddrNetlink::new(0, 0);
    sendto(&socket, &question(remote, local), SendFlags::empty(), &kernel).ok()?;
    // The kernel answers before `sendto` returns.
    let mut answer = [0; 512];
    let (length, _, sender) = recvfrom(&socket, &mut answer[..], RecvFlags::DONTWAIT).ok()?;
    // Another process cannot have the address of the kernel.
    let from_kernel = SocketAddrNetlink::try_from(sender?).is_ok_and(|sender| sender.pid() == kernel.pid());
    if from_kernel { server_in(answer.get(..length)?, remote, local) } else { None }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::own_uid;
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::path::Path;

    #[test]
    fn the_kernel_names_the_owner_of_one_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let remote = listener.local_addr().unwrap().port();
        let client = TcpStream::connect(("127.0.0.1", remote)).unwrap();
        let local = client.local_addr().unwrap().port();
        let (accepted, _) = listener.accept().unwrap();
        let Some(server) = ask(local, remote) else {
            // Some systems do not have the module, or do not allow the question.
            assert!(!Path::new("/sys/module/tcp_diag").exists(), "no answer, but the module is there");
            eprintln!("SKIP: this system does not answer questions about one connection");
            return;
        };
        // The file number tells the server side from the other end, which belongs to the same user here.
        let inode = rustix::fs::fstat(&accepted).unwrap().st_ino;
        assert_eq!(server, Server { uid: own_uid(), inode });
        // For other ends the kernel can name the socket that waits for connections.
        assert_eq!(ask(1, remote), None);
        assert_eq!(ask(local, 1), None);
        // An end that is closing is no proof.
        accepted.shutdown(Shutdown::Write).unwrap();
        assert_eq!(ask(local, remote), None);
    }

    #[test]
    fn an_administrator_can_change_the_number_of_unknown_users() {
        assert_eq!((number_in("1000\n"), number_in("65534\n"), number_in("")), (1000, 65534, 65534));
    }

    #[test]
    fn an_owner_needs_an_accepted_connection() {
        let owner = |uid, inode| Server { uid, inode }.owner();
        assert_eq!((owner(0, 0), owner(1000, 0)), (None, None));
        assert_eq!((owner(0, 7), owner(1000, 7)), (Some(0), Some(1000)));
    }

    #[test]
    fn only_the_answer_to_the_question_counts() {
        let both = ends(9222, 40000);
        assert_eq!(both[..8], [0x24, 0x06, 0x9C, 0x40, 127, 0, 0, 1]);
        assert_eq!(both[8..], [[0; 12].as_slice(), &[127, 0, 0, 1], &[0; 12]].concat());
        let mut answer = vec![0; OWNER + 8];
        answer[4..6].copy_from_slice(&BY_FAMILY.to_ne_bytes());
        answer[HEADER..HEADER + 2].copy_from_slice(&[FAMILY_IPV4, ESTABLISHED]);
        answer[ANSWER_ENDS..ANSWER_ENDS + ENDS].copy_from_slice(&both);
        answer[OWNER..OWNER + 4].copy_from_slice(&1234u32.to_ne_bytes());
        answer[OWNER + 4..].copy_from_slice(&5678u32.to_ne_bytes());
        assert_eq!(server_in(&answer, 9222, 40000), Some(Server { uid: 1234, inode: 5678 }));
        assert_eq!(server_in(&answer, 40000, 9222), None);
        for place in [4, HEADER, HEADER + 1, ANSWER_ENDS, ANSWER_ENDS + 3, ANSWER_ENDS + 4, ANSWER_ENDS + 23]
        {
            let mut other = answer.clone();
            other[place] ^= 3;
            assert_eq!(server_in(&other, 9222, 40000), None, "{place}");
        }
        for length in 0..answer.len() {
            assert_eq!(server_in(&answer[..length], 9222, 40000), None, "{length}");
        }
    }
}

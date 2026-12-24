//! Sockets that the standard library cannot make.

use super::handle::{denied, os_error};
use std::io;
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::windows::io::{
    AsRawHandle, AsRawSocket, FromRawSocket, IntoRawHandle, OwnedHandle, OwnedSocket, RawSocket,
};
use std::sync::Once;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Networking::WinSock::{
    AF_INET, IN_ADDR, IN_ADDR_0, IPPROTO_TCP, SO_EXCLUSIVEADDRUSE, SO_TYPE, SOCK_STREAM, SOCKADDR_IN, SOCKET,
    SOL_SOCKET, WSA_FLAG_NO_HANDLE_INHERIT, WSA_FLAG_OVERLAPPED, WSADATA, WSAGetLastError, WSASocketW,
    WSAStartup, bind, getsockopt, listen, setsockopt,
};
use windows::Win32::System::IO::CancelIoEx;
use windows::core::PSTR;

fn start() {
    static START: Once = Once::new();
    START.call_once(|| {
        let mut data = WSADATA::default();
        // SAFETY: `data` is a valid place. The library stays loaded for the life of the process.
        unsafe { WSAStartup(0x0202, &mut data) };
    });
}

fn last_error() -> io::Error {
    // SAFETY: the call only reads a number of this thread.
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() }.0)
}

/// Take a handle as a socket; a handle of another kind is closed.
pub fn from_handle(handle: OwnedHandle) -> io::Result<OwnedSocket> {
    start();
    let value = handle.as_raw_handle() as usize;
    let mut kind = [0_u8; 4];
    let mut size = kind.len() as i32;
    // SAFETY: `size` is the size of the buffer, and a handle that is no socket makes the call fail.
    let failed =
        unsafe { getsockopt(SOCKET(value), SOL_SOCKET, SO_TYPE, PSTR(kind.as_mut_ptr()), &mut size) };
    if failed != 0 {
        return Err(denied("the lent handle is not a socket"));
    }
    let _ = handle.into_raw_handle();
    // SAFETY: the handle is a socket, and the line above gave its ownership away.
    Ok(unsafe { OwnedSocket::from_raw_socket(value as RawSocket) })
}

/// Wake each thread that waits on a connection. Windows ends the waits itself only for some of them when a connection
/// is shut down.
pub fn cancel(connection: &TcpStream) {
    // SAFETY: the socket is open while the reference lives. Without a structure the call is for every wait on it.
    let _ = unsafe { CancelIoEx(HANDLE(connection.as_raw_socket() as *mut _), None) };
}

/// Listen on a loopback port that no other socket can share. By default another program could take a part of the
/// connections with a socket option of its own.
pub fn listen_exclusive(port: u16, queue: i32) -> io::Result<TcpListener> {
    start();
    let flags = WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT;
    // SAFETY: the call has no pointers.
    let socket = unsafe { WSASocketW(AF_INET.0.into(), SOCK_STREAM.0, IPPROTO_TCP.0, None, 0, flags) }
        .map_err(os_error)?;
    // SAFETY: the socket is new, so this value is its only owner.
    let owner = unsafe { TcpListener::from_raw_socket(socket.0 as RawSocket) };
    let address = SOCKADDR_IN {
        sin_family: AF_INET,
        sin_port: port.to_be(),
        sin_addr: IN_ADDR { S_un: IN_ADDR_0 { S_addr: u32::from_ne_bytes(Ipv4Addr::LOCALHOST.octets()) } },
        ..Default::default()
    };
    let checked = |failed: i32| if failed == 0 { Ok(()) } else { Err(last_error()) };
    // SAFETY: the socket is open, and the address and its size belong together.
    unsafe {
        checked(setsockopt(socket, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, Some(&1_i32.to_ne_bytes())))?;
        checked(bind(socket, (&raw const address).cast(), size_of::<SOCKADDR_IN>() as i32))?;
        checked(listen(socket, queue))?;
    }
    Ok(owner)
}

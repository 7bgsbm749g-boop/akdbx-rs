//! The program needs the sockets and accounts of a Unix system.

#[cfg(unix)]
mod unix;
#[cfg(unix)]
mod windows;

fn main() {
    #[cfg(unix)]
    unix::main();
}

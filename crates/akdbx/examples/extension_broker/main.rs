//! The program needs the sockets and accounts of a Unix system.

#[cfg(unix)]
mod unix;

fn main() {
    #[cfg(unix)]
    unix::main();
}

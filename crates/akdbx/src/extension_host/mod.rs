//! The native messaging host of the fill extension, its installation, and the build of the extension.
//!
//! A browser starts the host only for the fixed extension ID. The host connects to the running broker with the same
//! checks of the peer as the command line, and passes limited messages in both directions. It keeps no state, writes
//! no file and logs nothing. Secrets pass through it only sealed to the key of the paired extension, so the host
//! never sees one.

pub mod build;
pub mod firefox;
pub mod install;
pub mod launcher;
pub mod relay;

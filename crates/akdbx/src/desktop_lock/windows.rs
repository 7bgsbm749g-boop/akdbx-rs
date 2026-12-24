//! Lock events of Windows: from a helper process with a window, or from the service that runs the broker.

use super::{Listener, Source, WatchState};
use crate::runtime::service_stop;
use crate::windows::lock_helper::COMMAND;
use crate::windows::service::EVENTS;
use std::io::{self, BufReader, Read, Write};
use std::os::windows::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::time::Duration;
use windows::Win32::System::Threading::CREATE_NO_WINDOW;

pub(super) fn sources() -> Vec<Source> {
    if service_stop().is_none() {
        return vec![Source { name: "windows", listen: Box::new(listen) }];
    }
    // A service has no window: its control handler passes the session and power events.
    let listen = |listener: &Listener<'_>| {
        EVENTS.listen(listener.lock, listener.ready, listener.stop);
        Ok(())
    };
    vec![Source { name: "windows_service", listen: Box::new(listen) }]
}

/// The helper process, which ends with this value.
struct Helper(Child);

impl Drop for Helper {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn listen(listener: &Listener<'_>) -> io::Result<()> {
    let mut command = Command::new(std::env::current_exe()?);
    command.args([COMMAND, &std::process::id().to_string()]).creation_flags(CREATE_NO_WINDOW.0);
    command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
    let mut helper = Helper(command.spawn()?);
    let (Some(mut answers), Some(events)) = (helper.0.stdin.take(), helper.0.stdout.take()) else {
        return Err(io::ErrorKind::BrokenPipe.into());
    };
    let (sender, receiver) = channel();
    // This thread ends with the helper, which closes the other end of the pipe.
    std::thread::Builder::new().name("akdbx-lock-helper".to_owned()).spawn(move || {
        for event in BufReader::new(events).bytes().map_while(Result::ok) {
            if sender.send(event).is_err() {
                return;
            }
        }
    })?;
    while !listener.stop.is_set() {
        match receiver.recv_timeout(Duration::from_millis(500)) {
            Ok(b'R') => (listener.ready)(WatchState::Listening),
            Ok(b'L') => {
                (listener.lock)();
                // The helper holds a suspend until this arrives.
                let _ = answers.write_all(b"A");
            }
            Ok(_) | Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return Ok(()),
        }
    }
    Ok(())
}

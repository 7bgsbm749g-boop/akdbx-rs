//! The screen locks, sleeps and wakes of the login session, from a helper process.

use super::{Listener, WatchState};
use crate::macos_lock_helper::{EVENT, READY};
use crate::unix_wait::readable;
use std::io::{self, Read};
use std::process::{Command, Stdio};
use std::time::Duration;

const TICK: Duration = Duration::from_millis(500);

#[cfg(target_os = "macos")]
pub fn source() -> super::Source {
    super::Source {
        name: crate::lock_watch::SOURCE,
        listen: Box::new(|listener| listen(listener, crate::macos_lock_helper::command())),
    }
}

fn listen(listener: &Listener<'_>, mut helper: Command) -> io::Result<()> {
    let mut process = helper.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn()?;
    // The helper ends when its input closes, so the input stays open here.
    let _input = process.stdin.take();
    let output = process.stdout.take();
    let run = || -> io::Result<()> {
        let mut output = output.ok_or(io::ErrorKind::BrokenPipe)?;
        let mut events = [0; 4096];
        while !listener.stop.is_set() {
            if !readable(&[&output], TICK)?[0] {
                continue;
            }
            let size = output.read(&mut events)?;
            if size == 0 {
                break;
            }
            if events[..size].contains(&READY) {
                (listener.ready)(WatchState::Listening);
            }
            if events[..size].contains(&EVENT) {
                (listener.lock)();
            }
        }
        Ok(())
    };
    let result = run();
    let _ = process.kill();
    let _ = process.wait();
    result
}

#[cfg(test)]
mod tests {
    use super::super::Stop;
    use super::*;
    use std::cell::RefCell;
    use std::time::Instant;

    fn hear(script: &str, stop: &Stop) -> Vec<&'static str> {
        let heard = RefCell::new(Vec::new());
        let listener = Listener {
            lock: &|| heard.borrow_mut().push("lock"),
            ready: &|state| heard.borrow_mut().push(state.as_str()),
            stop,
        };
        let mut helper = Command::new("sh");
        helper.args(["-c", script]);
        listen(&listener, helper).unwrap();
        heard.into_inner()
    }

    #[test]
    fn the_bytes_of_the_helper_are_heard_until_its_end() {
        let stop = Stop::default();
        assert_eq!(hear("printf RL; sleep 0.3; printf LL", &stop), ["listening", "lock", "lock"]);
        assert!(hear("exit 1", &stop).is_empty());
    }

    #[test]
    fn a_stop_ends_the_helper() {
        let stop = Stop::default();
        let begin = Instant::now();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(Duration::from_millis(100));
                stop.set();
            });
            assert_eq!(hear("printf R; exec sleep 60", &stop), ["listening"]);
        });
        assert!(begin.elapsed() < Duration::from_secs(10));
    }
}

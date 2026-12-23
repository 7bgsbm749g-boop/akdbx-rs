//! A lock while the broker in its own account restarts.
//!
//! The old broker may give its open vault to the next one. So a lock that finds no broker tries again until the
//! next one answers; a lock is the same request when it is sent twice. The old broker closes its socket first and
//! then finishes the work that it took. That can take as long as a lock waits for a merge, so the retries go on
//! for that long while the unit stops or starts.

use super::request::{Call, RequestError, Requests, seconds_for};
use crate::android_route::process;
use crate::json::Object;
use crate::runtime::own_uid;
use crate::{clock, users};
use std::process::Command;
use std::time::Duration;

/// The time in which a new broker can take the vault of the old one, in seconds.
const WINDOW: f64 = 10.0;
/// The time for a new broker to start: its unit counts as active at once.
const START: f64 = 5.0;
const PAUSE: Duration = Duration::from_millis(200);

/// Whether the broker unit of this user stops or starts now.
fn unit_changes() -> bool {
    let Some(user) = users::by(users::Key::Uid(own_uid())) else { return false };
    let mut command = Command::new("systemctl");
    command.args(["is-active", &format!("akdbx-{}.service", user.name)]);
    let Ok(finished) = process::run(&mut command, Duration::from_secs(5)) else { return false };
    let state = String::from_utf8_lossy(&finished.stdout);
    ["activating", "deactivating", "reloading"].contains(&state.trim())
}

/// A broker that stops closes its socket and drops the connections that it did not take.
fn can_be_a_restart(error: &RequestError) -> bool {
    matches!(error, RequestError::NotRunning | RequestError::Closed(_) | RequestError::Protocol(_))
}

pub fn lock(broker: &dyn Requests, payload: &Object) -> Result<Object, RequestError> {
    let send = || broker.call(payload.clone(), Call::default());
    let limit = seconds_for(payload) as f64;
    retry(send, limit, clock::monotonic, || std::thread::sleep(PAUSE), unit_changes)
}

fn retry(
    mut send: impl FnMut() -> Result<Object, RequestError>,
    limit: f64,
    now: impl Fn() -> f64,
    mut pause: impl FnMut(),
    mut changing: impl FnMut() -> bool,
) -> Result<Object, RequestError> {
    let start = now();
    let mut moved = start;
    loop {
        let error = match send() {
            Err(error) if can_be_a_restart(&error) => error,
            result => return result,
        };
        let time = now();
        if time - start >= limit {
            return Err(error);
        }
        if changing() {
            moved = time;
        } else if time - moved >= WINDOW + START {
            return Err(error);
        }
        pause();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::json;
    use std::cell::Cell;

    /// Run a lock on a fake clock. Returns its result and the time that it took.
    fn run(
        answer: impl Fn(f64) -> Result<Object, RequestError>,
        changing: impl Fn(f64) -> bool,
    ) -> (Result<Object, RequestError>, f64) {
        let time = Cell::new(100.0);
        let since = || time.get() - 100.0;
        let pause = || time.set(time.get() + 0.2);
        let result = retry(|| answer(since()), 490.0, || time.get(), pause, || changing(since()));
        (result, since())
    }

    fn locked() -> Object {
        json!({"ok": true, "locked": true}).as_object().unwrap().clone()
    }

    #[test]
    fn a_lock_waits_for_the_next_broker() {
        let closed = || RequestError::Closed(std::io::ErrorKind::ConnectionReset.into());
        for error in [|| RequestError::NotRunning, || RequestError::Protocol("connection closed".into())] {
            let (result, time) = run(|time| if time < 7.0 { Err(error()) } else { Ok(locked()) }, |_| false);
            assert!(result.is_ok() && (7.0..7.5).contains(&time));
        }
        // The unit stops for longer than a new broker has to start.
        let (result, time) =
            run(|time| if time < 60.0 { Err(closed()) } else { Ok(locked()) }, |time| time < 50.0);
        assert!(result.is_ok() && time >= 60.0);
    }

    #[test]
    fn a_lock_without_a_broker_ends() {
        let missing = |_| Err(RequestError::NotRunning);
        let (result, time) = run(missing, |_| false);
        assert!(matches!(result, Err(RequestError::NotRunning)) && (15.0..15.5).contains(&time));
        let (result, time) = run(missing, |time| time < 30.0);
        assert!(result.is_err() && (44.5..45.5).contains(&time));
        let (result, time) = run(missing, |_| true);
        assert!(result.is_err() && (490.0..490.5).contains(&time));
    }

    #[test]
    fn another_error_or_an_answer_ends_the_wait() {
        let (result, time) = run(|_| Err(RequestError::TimedOut), |_| true);
        assert!(matches!(result, Err(RequestError::TimedOut)) && time == 0.0);
        let refused = |_| Err(RequestError::Permission("broker path is not a Unix socket".into()));
        assert!(matches!(run(refused, |_| true).0, Err(RequestError::Permission(_))));
        assert_eq!(run(|_| Ok(locked()), |_| true).0.unwrap(), locked());
    }
}

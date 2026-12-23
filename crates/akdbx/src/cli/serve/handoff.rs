//! The open vault that a restart of this broker keeps. Only a broker in its own account on Linux has one.

use crate::broker::Broker;
use std::path::Path;
use std::sync::Arc;

#[cfg(target_os = "linux")]
use crate::restart_handoff::{self, Notifier, Payload, Service, Variables};

/// What the last broker of this unit gave, before it is taken.
#[cfg(target_os = "linux")]
pub struct Offer(Variables);

#[cfg(target_os = "linux")]
impl Offer {
    /// Read what the unit passed, and hide it from every child process.
    ///
    /// # Safety
    /// The process must not have started another thread.
    pub unsafe fn of_process() -> Offer {
        let offer = Offer(Variables::of_process());
        // SAFETY: the caller promises that no other thread uses the environment.
        unsafe { Variables::remove_from_process() };
        offer
    }

    /// Whether a session waits for this broker. It has only a short time.
    pub fn is_pending(&self) -> bool {
        self.0.has_session()
    }

    /// Take the session out of the store of the unit. Any other broker than one in its own account only drops it.
    pub fn take(self) -> Handoff {
        // SAFETY: nothing of this process uses the descriptors that systemd passed.
        let (notifier, session) = unsafe { restart_handoff::take(&self.0) };
        Handoff { notifier, session, given: None }
    }
}

#[cfg(target_os = "linux")]
pub struct Handoff {
    notifier: Option<Notifier>,
    session: Option<Payload>,
    /// The number of lock requests at the capture of a session that the unit now holds.
    given: Option<u64>,
}

#[cfg(target_os = "linux")]
fn service<'a>(database: &'a Path, keyfile: Option<&'a Path>) -> Service<'a> {
    Service { database, keyfile, client_uid: crate::runtime::client_uid() }
}

#[cfg(target_os = "linux")]
impl Handoff {
    /// Whether this broker can give its session to the next one.
    pub fn is_possible(&self) -> bool {
        self.notifier.is_some()
    }

    /// Open the vault of the taken session in the background. The lock watch must run already.
    pub fn restore(&mut self, broker: &Arc<Broker>, database: &Path, keyfile: Option<&Path>) {
        if let Some(session) = self.session.take() {
            let _ = restart_handoff::start_restore(broker, session, service(database, keyfile));
        }
    }

    /// Lock the broker and give its session to the unit.
    pub fn give(&mut self, broker: &Broker, database: &Path, keyfile: Option<&Path>) -> bool {
        let session = restart_handoff::capture(broker, service(database, keyfile));
        let given = self.notifier.as_ref().zip(session);
        self.given =
            given.and_then(|(notifier, session)| notifier.give(broker, &session).then_some(session.locks));
        self.given.is_some()
    }

    /// Take the session back when a lock request came after the capture, or when one can still come.
    pub fn finish(&self, broker: &Broker, watch_ended: bool) {
        if let (Some(notifier), Some(locks)) = (&self.notifier, self.given)
            && (broker.lock_requests() != locks || !watch_ended)
        {
            notifier.withdraw();
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub struct Offer;

#[cfg(not(target_os = "linux"))]
impl Offer {
    /// # Safety
    /// This does nothing.
    pub unsafe fn of_process() -> Offer {
        Offer
    }

    pub fn is_pending(&self) -> bool {
        false
    }

    pub fn take(self) -> Handoff {
        Handoff
    }
}

#[cfg(not(target_os = "linux"))]
pub struct Handoff;

#[cfg(not(target_os = "linux"))]
impl Handoff {
    pub fn is_possible(&self) -> bool {
        false
    }

    pub fn restore(&mut self, _broker: &Arc<Broker>, _database: &Path, _keyfile: Option<&Path>) {}

    pub fn give(&mut self, _broker: &Broker, _database: &Path, _keyfile: Option<&Path>) -> bool {
        false
    }

    pub fn finish(&self, _broker: &Broker, _watch_ended: bool) {}
}

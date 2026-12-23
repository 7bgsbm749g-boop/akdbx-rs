//! The parts of the browser routes that a page on an Android device uses too.

use super::adb::AdbStream;
use super::devtools::PageConnection;
use super::{PageScripts, Services};
use crate::browser_code::{CODE_PIN_SCRIPT, PIN_EXTRA};
use crate::browser_password::cdp::{Cdp, Connection, PASSWORD_LIMITS, Stream};
use crate::browser_password::{READ_CAPTURE, valid_read_selector};
use crate::card_hit_test;
use crate::card_processor::PIN_SCRIPT;
use crate::cdp_peer::verify_peer;
use crate::json::{Object, Value, json};
use crate::target_error::TargetError;
use std::io;
use std::net::Shutdown;
use std::sync::Arc;
use std::time::{Duration, Instant};

type Result<T> = std::result::Result<T, TargetError>;

impl Stream for AdbStream {
    fn set_timeout(&self, timeout: Duration) -> io::Result<()> {
        AdbStream::set_timeout(self, timeout)
    }

    fn shut_down(&self) {
        let _ = match self {
            AdbStream::Tcp(stream) => stream.shutdown(Shutdown::Both),
            #[cfg(unix)]
            AdbStream::Unix(stream) => stream.shutdown(Shutdown::Both),
        };
    }
}

impl PageConnection for Connection<AdbStream> {
    fn call_within(
        &mut self,
        method: &str,
        params: Value,
        session: Option<&str>,
        timeout: Duration,
    ) -> Result<Object> {
        Cdp::call_within(self, method, params, session, timeout)
    }

    fn post(&mut self, method: &str, params: Value, session: &str) -> Result<u64> {
        Connection::post(self, method, params, session)
    }

    fn receive(&mut self, until: Instant) -> Result<Object> {
        self.next(until)
    }

    fn retained_node(&mut self, session: &str, object: &str) -> Result<i64> {
        card_hit_test::retained_node(self, session, object)
    }

    fn hit(&mut self, session: &str, point: &Value, node: i64, frame: &str) -> Result<bool> {
        card_hit_test::hit(self, session, Some(point), node, frame, None)
    }
}

/// What the route takes from the computer that the broker runs on.
pub fn services(card_fields: &'static [&'static str], identity_fields: &'static [&'static str]) -> Services {
    let scripts = PageScripts {
        element: PIN_SCRIPT.clone(),
        code: CODE_PIN_SCRIPT.clone(),
        code_arguments: PIN_EXTRA.map(|value| json!(value)).into(),
        read: READ_CAPTURE.to_owned(),
        is_read_selector: valid_read_selector,
    };
    Services::new(
        Arc::new(|stream| verify_peer(stream, None).is_ok()),
        Arc::new(|url, stream| Ok(Box::new(Connection::open(stream, url, PASSWORD_LIMITS)?))),
        scripts,
        card_fields,
        identity_fields,
    )
}

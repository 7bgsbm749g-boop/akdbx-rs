//! The reply to a private page's form, kept so that a page that lost it can ask again.
//!
//! The page script sends a new random request ID with each form POST (`X-Akdbx-Request`). The broker keeps its
//! reply to that request for a while. A page that did not get the reply asks for it: a GET of its own page URL,
//! with its own token, and the request ID in `X-Akdbx-Result`. A reply is bound to the page's path, token and
//! caller identity, so another page or a caller with the same link cannot read it. The broker's connection slots
//! bound the unfinished requests, and at most `KEEP` finished replies are kept.

use crate::clock::Clock;
use indexmap::IndexMap;
use parking_lot::{Condvar, Mutex};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

pub const REQUEST_HEADER: &str = "X-Akdbx-Request";
pub const RESULT_HEADER: &str = "X-Akdbx-Result";
/// How long one ask waits for a running request; the server also keeps it within the ask's deadline.
pub const WAIT: Duration = Duration::from_secs(10);
pub const KEEP_SECONDS: f64 = 600.0;
pub const KEEP: usize = 32;

/// The request ID in a header value: 128 random bits as lower-case hex.
pub fn request_id(value: Option<&str>) -> Option<&str> {
    value.filter(|id| id.len() == 32 && id.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')))
}

fn key(path: &str, token: &str, identity: &str) -> [u8; 32] {
    Sha256::digest([path, token, identity].join("\0")).into()
}

/// A complete reply: its status, content type and body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    pub content_type: String,
    pub body: Vec<u8>,
}

/// What the broker knows about one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// The kept reply, unchanged.
    Done(Arc<Reply>),
    /// The request still runs.
    Working,
    /// The request ended before any work; nothing changed.
    Nothing,
    /// The broker has no reply for this request ID, page and caller.
    Unknown,
}

impl Answer {
    /// The value of the `X-Akdbx-Result` header.
    pub fn name(&self) -> &'static str {
        match self {
            Answer::Done(_) => "done",
            Answer::Working => "working",
            Answer::Nothing => "none",
            Answer::Unknown => "unknown",
        }
    }
}

/// One form POST whose reply is kept.
pub struct Request {
    id: String,
    key: [u8; 32],
    /// Only the holder of the table's lock takes this one.
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// `None` while the request runs.
    outcome: Option<Answer>,
    ended: f64,
    reply: Option<Arc<Reply>>,
    cut: bool,
}

/// The kept replies of one broker's private pages, in memory only.
pub struct PageResults {
    clock: Clock,
    changed: Condvar,
    /// The finished requests are in the order in which they ended.
    requests: Mutex<IndexMap<String, Arc<Request>>>,
}

impl PageResults {
    pub fn new(clock: Clock) -> Self {
        PageResults { clock, changed: Condvar::new(), requests: Mutex::default() }
    }

    /// Keep the reply of a new request; `None` when this request ID came before, because it runs once.
    pub fn begin(&self, id: &str, path: &str, token: &str, identity: &str) -> Option<Arc<Request>> {
        let mut requests = self.requests.lock();
        self.prune(&mut requests);
        if requests.contains_key(id) {
            return None;
        }
        let request =
            Arc::new(Request { id: id.to_owned(), key: key(path, token, identity), state: Mutex::default() });
        requests.insert(id.to_owned(), request.clone());
        Some(request)
    }

    /// Keep the reply before it is written, so a closed connection does not lose it.
    ///
    /// The first reply is the request's result: an error page for the closed connection must not replace it.
    pub fn record(&self, request: &Request, status: u16, content_type: &str, body: &[u8]) {
        let _requests = self.requests.lock();
        request.state.lock().reply.get_or_insert_with(|| {
            Arc::new(Reply { status, content_type: content_type.to_owned(), body: body.to_vec() })
        });
    }

    /// The form did not arrive whole, so no work runs for it.
    pub fn cut(&self, request: &Request) {
        let _requests = self.requests.lock();
        request.state.lock().cut = true;
    }

    /// End a request. Without a kept reply, only a stop at the connection deadline changed nothing for sure.
    pub fn finish(&self, request: &Request, raised: bool, expired: bool) {
        let mut requests = self.requests.lock();
        {
            let mut state = request.state.lock();
            // The handlers check the deadline before any work, and a cut form is refused.
            state.outcome = Some(match state.reply.take() {
                _ if state.cut => Answer::Nothing,
                Some(reply) => Answer::Done(reply),
                None if expired && !raised => Answer::Nothing,
                // The record stays, so its ID still runs once.
                None => Answer::Unknown,
            });
            state.ended = self.clock.now();
        }
        if requests.get(&request.id).is_some_and(|kept| std::ptr::eq(&**kept, request))
            && let Some((id, kept)) = requests.shift_remove_entry(&request.id)
        {
            // The count limit drops the oldest to end, not a long request that has just ended.
            requests.insert(id, kept);
        }
        self.changed.notify_all();
        self.prune(&mut requests);
    }

    /// Answer a page that asks for a reply. A running request holds the ask for at most `wait`.
    pub fn answer(
        &self,
        id: Option<&str>,
        path: &str,
        token: &str,
        identity: &str,
        wait: Duration,
    ) -> Answer {
        let key = key(path, token, identity);
        let until = Instant::now() + wait;
        let mut requests = self.requests.lock();
        self.prune(&mut requests);
        let Some(request) = request_id(id).and_then(|id| requests.get(id)).cloned() else {
            return Answer::Unknown;
        };
        if !bool::from(request.key.ct_eq(&key)) {
            return Answer::Unknown;
        }
        loop {
            if let Some(outcome) = request.state.lock().outcome.clone() {
                return outcome;
            }
            if Instant::now() >= until {
                return Answer::Working;
            }
            self.changed.wait_until(&mut requests, until);
        }
    }

    /// Running requests stay: each holds a connection slot.
    fn prune(&self, requests: &mut IndexMap<String, Arc<Request>>) {
        let now = self.clock.now();
        requests.retain(|_, request| {
            let state = request.state.lock();
            state.outcome.is_none() || now - state.ended < KEEP_SECONDS
        });
        let finished = |request: &Request| request.state.lock().outcome.is_some();
        let mut extra = requests.values().filter(|request| finished(request)).count().saturating_sub(KEEP);
        requests.retain(|_, request| {
            let drop = extra > 0 && finished(request);
            extra -= usize::from(drop);
            !drop
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: Duration = Duration::ZERO;

    fn results() -> (PageResults, Arc<Mutex<f64>>) {
        let time = Arc::new(Mutex::new(1000.0));
        let read = time.clone();
        (PageResults::new(Clock::new(move || *read.lock())), time)
    }

    fn id(number: usize) -> String {
        format!("{number:032x}")
    }

    #[test]
    fn only_a_page_request_id_is_one() {
        assert_eq!(request_id(Some(&id(255))), Some(id(255).as_str()));
        for value in [String::new(), "F".repeat(32), "a".repeat(31), "a".repeat(33), id(1) + "\n"] {
            assert_eq!(request_id(Some(&value)), None);
        }
        assert_eq!(request_id(None), None);
    }

    #[test]
    fn the_first_reply_is_kept_for_its_page_and_caller() {
        let (results, _) = results();
        let request = results.begin(&id(1), "/p", "t", "me").unwrap();
        assert!(results.begin(&id(1), "/p", "t", "me").is_none());
        let ask = |path, token, identity| results.answer(Some(&id(1)), path, token, identity, NOW);
        assert_eq!(ask("/p", "t", "me"), Answer::Working);
        results.record(&request, 200, "text/html", b"saved");
        results.record(&request, 500, "text/html", b"error");
        results.finish(&request, true, true);
        let Answer::Done(reply) = ask("/p", "t", "me") else { panic!("no reply") };
        assert_eq!((reply.status, reply.body.as_slice()), (200, &b"saved"[..]));
        for (path, token, identity) in [("/q", "t", "me"), ("/p", "u", "me"), ("/p", "t", "you")] {
            assert_eq!(ask(path, token, identity), Answer::Unknown);
        }
        assert_eq!(results.answer(Some("x"), "/p", "t", "me", NOW), Answer::Unknown);
        assert!(results.begin(&id(1), "/p", "t", "me").is_none());
    }

    #[test]
    fn an_end_without_a_reply_says_what_is_certain() {
        let (results, _) = results();
        for (number, (cut, replied, raised, expired, name)) in [
            (true, true, false, false, "none"),
            (true, false, true, false, "none"),
            (false, false, false, true, "none"),
            (false, false, true, true, "unknown"),
            (false, false, false, false, "unknown"),
            (false, true, false, true, "done"),
        ]
        .into_iter()
        .enumerate()
        {
            let request = results.begin(&id(number), "/p", "t", "me").unwrap();
            if cut {
                results.cut(&request);
            }
            if replied {
                results.record(&request, 200, "text/html", b"");
            }
            results.finish(&request, raised, expired);
            assert_eq!(results.answer(Some(&id(number)), "/p", "t", "me", NOW).name(), name, "{number}");
        }
    }

    #[test]
    fn old_and_extra_replies_go_and_running_requests_stay() {
        let (results, time) = results();
        let known = |number| results.answer(Some(&id(number)), "/p", "t", "me", NOW) != Answer::Unknown;
        let long = results.begin(&id(0), "/p", "t", "me").unwrap();
        for number in 1..=KEEP + 1 {
            let request = results.begin(&id(number), "/p", "t", "me").unwrap();
            results.record(&request, 200, "text/html", b"");
            results.finish(&request, false, false);
        }
        assert!(known(0) && !known(1) && known(2));
        // The long request ended last, so another one goes.
        results.record(&long, 200, "text/html", b"");
        results.finish(&long, false, false);
        assert!(known(0) && !known(2) && known(3));
        *time.lock() += KEEP_SECONDS;
        assert!(!known(0) && !known(KEEP + 1));
    }

    #[test]
    fn an_ask_waits_for_the_running_request() {
        let (results, _) = results();
        let request = results.begin(&id(1), "/p", "t", "me").unwrap();
        std::thread::scope(|scope| {
            let ask = scope.spawn(|| results.answer(Some(&id(1)), "/p", "t", "me", Duration::from_secs(10)));
            std::thread::sleep(Duration::from_millis(30));
            results.record(&request, 200, "text/html", b"late");
            results.finish(&request, false, false);
            assert_eq!(ask.join().unwrap().name(), "done");
        });
    }
}

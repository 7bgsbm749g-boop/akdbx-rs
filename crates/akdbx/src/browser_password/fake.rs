//! A fake browser for tests: the answers of one tab with one field, behind a real loopback DevTools listener or
//! directly as a connection.

use super::cdp::{Cdp, Result};
use super::endpoint::Connector;
use super::{ACCEPTS_TOTP, FILL, READ, RENDERER_TIME};
use crate::json::{Object, Value, json};
use crate::target_error::TargetError;
use parking_lot::Mutex;
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;
use tungstenite::Message;

pub const TOP: &str = "https://example.com/login";
pub const PATH: &str = "/devtools/browser/synthetic";

type Answer = dyn FnMut(&str, &Value) -> Option<Value> + Send;

/// One tab. `answer` can replace any reply; without one, a reply of the plain tab is given.
pub struct Tab {
    pub methods: Vec<String>,
    /// The first three arguments of each fill.
    pub delivered: Vec<Value>,
    pub answer: Box<Answer>,
}

pub type SharedTab = Arc<Mutex<Tab>>;

pub fn tab(answer: impl FnMut(&str, &Value) -> Option<Value> + Send + 'static) -> SharedTab {
    Arc::new(Mutex::new(Tab { methods: Vec::new(), delivered: Vec::new(), answer: Box::new(answer) }))
}

pub fn plain_tab() -> SharedTab {
    tab(|_, _| None)
}

impl Tab {
    /// The reply to a call; `None` is an error reply.
    fn reply(&mut self, method: &str, params: &Value) -> Option<Value> {
        self.methods.push(method.to_owned());
        if let Some(value) = (self.answer)(method, params) {
            return if value == "error" { None } else { Some(value) };
        }
        let function = params["functionDeclaration"].as_str().unwrap_or_default();
        Some(match method {
            "Target.getTargets" => {
                json!({"targetInfos": [{"type": "page", "url": TOP, "targetId": "page"}]})
            }
            "Target.getTargetInfo" if params["targetId"] == "page" => {
                json!({"targetInfo": {"type": "page", "url": TOP, "targetId": "page"}})
            }
            "Target.getTargetInfo" => return None,
            "Target.attachToTarget" => json!({"sessionId": "session"}),
            "Page.getFrameTree" => json!({"frameTree": {"frame": {
                "id": "frame", "url": TOP, "securityOrigin": "https://example.com", "secureContextType": "Secure"}}}),
            "Page.createIsolatedWorld" => json!({"executionContextId": 1}),
            "Runtime.evaluate" if params["returnByValue"] == true => {
                json!({"result": {"type": "object", "value": {"password": 1, "text": 1}}})
            }
            "Runtime.evaluate" => json!({"result": {"type": "object", "objectId": "field"}}),
            "Runtime.callFunctionOn" if function == RENDERER_TIME => json!({"result": {"value": 1000.5}}),
            "Runtime.callFunctionOn" if function == ACCEPTS_TOTP => json!({"result": {"value": true}}),
            "Runtime.callFunctionOn" if function == READ => json!({"result": {"value": "synthetic"}}),
            "Runtime.callFunctionOn" if function == FILL => {
                let values = params["arguments"].as_array().into_iter().flatten().take(3);
                self.delivered.push(values.map(|argument| argument["value"].clone()).collect());
                json!({"result": {"value": true}})
            }
            _ => json!({}),
        })
    }
}

/// A connection to a tab without a socket.
pub struct Direct(pub SharedTab);

impl Cdp for Direct {
    fn call_within(&mut self, method: &str, params: Value, _: Option<&str>, _: Duration) -> Result<Object> {
        match self.0.lock().reply(method, &params) {
            Some(Value::Object(reply)) => Ok(reply),
            _ => Err(TargetError::Unavailable),
        }
    }
}

pub fn connector(tab: &SharedTab) -> Connector {
    let tab = tab.clone();
    Box::new(move |_| Ok(Box::new(Direct(tab.clone())) as Box<dyn Cdp>))
}

/// A loopback DevTools listener of this user. Dropping it stops it.
pub struct DevTools {
    pub port: u16,
    pub accepted: Arc<Mutex<usize>>,
    ended: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl DevTools {
    /// `serve` gets each connection in turn.
    pub fn new(mut serve: impl FnMut(TcpStream) + Send + 'static) -> DevTools {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(Mutex::new(0));
        let ended = Arc::new(AtomicBool::new(false));
        let (stop, count) = (ended.clone(), accepted.clone());
        let worker = std::thread::spawn(move || {
            while let Ok((connection, _)) = listener.accept() {
                if stop.load(Ordering::SeqCst) {
                    return;
                }
                *count.lock() += 1;
                connection.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
                serve(connection);
            }
        });
        DevTools { port, accepted, ended, worker: Some(worker) }
    }

    pub fn for_tab(tab: &SharedTab) -> DevTools {
        let tab = tab.clone();
        DevTools::new(move |connection| {
            let Ok(mut socket) = tungstenite::accept(connection) else { return };
            while let Ok(message) = socket.read() {
                let Message::Text(text) = message else { continue };
                let call: Value = serde_json::from_str(&text).unwrap();
                let reply = match tab.lock().reply(call["method"].as_str().unwrap(), &call["params"]) {
                    Some(result) => json!({"id": call["id"], "result": result}),
                    None => json!({"id": call["id"], "error": {"message": "no"}}),
                };
                if socket.send(Message::text(reply.to_string())).is_err() {
                    return;
                }
            }
        })
    }

    /// What the browser writes into its profile.
    pub fn publish(&self, profile: &Path) {
        write_private(&profile.join("DevToolsActivePort"), &format!("{}\n{PATH}\n", self.port));
    }
}

impl Drop for DevTools {
    fn drop(&mut self) {
        self.ended.store(true, Ordering::SeqCst);
        // Not every system wakes a waiting listener when its socket is shut down, so a last connection does.
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        if let Some(worker) = self.worker.take() {
            worker.join().unwrap();
        }
    }
}

pub fn write_private(path: &Path, text: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, PermissionsExt::from_mode(0o600)).unwrap();
}

/// Close a server's end at once.
pub fn hang_up(connection: &TcpStream) {
    let _ = connection.shutdown(Shutdown::Both);
}

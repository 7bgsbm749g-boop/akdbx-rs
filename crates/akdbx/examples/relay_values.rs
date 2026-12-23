//! Read calls as JSON arrays, one per line, and print the answer of each.
//!
//! With the arguments `serve URL AUTHORITY FOLDER` it is a broker without a vault instead: it registers with the
//! relay at 127.0.0.1, serves a page that repeats the request, and reads `renew`, `rotate` and `stop`.

use akdbx::broker_identity::{self, IdentityStore, canonical_origin, verify_message};
use akdbx::broker_name::{self, CodenameStore};
use akdbx::json::{Value, json, spaced};
use akdbx::local_https::{Connection, ConnectionHandler, bind_local_page, local_origin};
use akdbx::relay::{
    CertificateInfo, ClientOptions, Endpoint, Patience, RelayClient, RelayStore, client_config, enable,
    key_to_pem, new_key_and_csr, rotate, wait_text,
};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use std::io::{BufRead, BufReader, Read, Write, stdin};
use std::net::TcpListener;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

fn text(result: Result<String, impl ToString>) -> Value {
    result.map_or_else(|error| json!({"error": error.to_string()}), Value::from)
}

fn answer(call: &[Value]) -> Value {
    let arg = |index: usize| call[index].as_str().expect("text");
    match arg(0) {
        "endpoint" => {
            Endpoint::parse(arg(1)).map_or(Value::Null, |e| json!([e.url, e.host, e.port, e.domain()]))
        }
        "local" => match local_origin(arg(1), call[2].as_i64()) {
            Ok(found) => json!([found.origin, found.port]),
            Err(error) => json!({"error": error}),
        },
        "origin" => text(canonical_origin(arg(1))),
        "codename" => text(broker_name::check(arg(1))),
        "wait" => wait_text(call[1].as_f64().expect("seconds")).into(),
        "file" => text(broker_identity::file_name(Path::new(arg(1)))),
        "pipe" => broker_identity::pipe_file_name(arg(1), arg(2)).into(),
        "validity" => {
            let time = |index: usize| call[index].as_i64().expect("seconds");
            let info = CertificateInfo { not_before: time(1), not_after: time(2) };
            json!([info.renew_at(), info.facts().map(|fact| json!([fact.0, fact.1]))])
        }
        "verify" => match verify_message(&call[1], call[2].as_str()) {
            Ok(statement) => statement,
            Err(error) => json!({"error": error.to_string()}),
        },
        // The trust file of Windows has other members; `windows_rules` checks it.
        #[cfg(unix)]
        "trust" => match akdbx::client_trust::parse(Path::new("/etc/x.json"), 1000, arg(1).as_bytes()) {
            Ok(t) => json!([t.broker_uid, t.socket.to_str(), t.unlock_origin, t.capture_socket.to_str()]),
            Err(error) => json!({"error": error.to_string()}),
        },
        "announce" => {
            let store = IdentityStore::new(Path::new(arg(1)), arg(2)).expect("a name");
            match store.announce(arg(3)) {
                Ok(identity) => json!([
                    identity.changed,
                    identity.message(),
                    identity.sign_hardware("0aff", 1234.5),
                    identity.sign_channel(&[4; 65], &[5; 65])
                ]),
                Err(error) => json!({"error": error.to_string()}),
            }
        }
        "rename" => CodenameStore::new(Path::new(arg(1))).apply(arg(2), call[3].as_str()).into(),
        "request" => {
            let (key, request) = new_key_and_csr(arg(1)).expect("a request");
            json!([key_to_pem(&key).as_str(), request])
        }
        "relay" => {
            let store = RelayStore::new(Path::new(arg(1)));
            match store.load() {
                Ok(Some(config)) => {
                    let certificate = store.certificate(&config.name).expect("the folder");
                    json!([
                        config.relay,
                        config.name,
                        config.broker_id,
                        config.public_port,
                        config.enabled,
                        config.origin(),
                        certificate.map(|info| [info.not_before, info.not_after])
                    ])
                }
                Ok(None) => Value::Null,
                Err(error) => json!({"error": error.to_string()}),
            }
        }
        name => panic!("unknown call {name}"),
    }
}

/// Repeats the first line and the size of the body of an HTTP request.
struct Repeat;

impl ConnectionHandler for Repeat {
    fn handle(&self, connection: &mut Connection) {
        let mut reader = BufReader::new(connection);
        let (mut first, mut length) = (String::new(), 0);
        let _ = reader.read_line(&mut first);
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).map_or(true, |count| count == 0) || line == "\r\n" {
                break;
            }
            if let Some(size) = line.strip_prefix("Content-Length: ") {
                length = size.trim().parse().unwrap_or(0);
            }
        }
        let mut body = Vec::new();
        let _ = reader.by_ref().take(length).read_to_end(&mut body);
        body.extend(first.trim().as_bytes());
        let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
        let _ = reader.into_inner().write_all(&[head.into_bytes(), body].concat());
    }
}

fn serve(url: &str, authority: &str, folder: &str) {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_file(authority).expect("the authority")).expect("a certificate");
    let tls = Arc::new(client_config(roots));
    let factory = |url: &str| {
        Ok(Endpoint {
            tls: Some(tls.clone()),
            connect_host: Some("127.0.0.1".into()),
            ..Endpoint::parse(url)?
        })
    };
    let (endpoint, store) = (factory(url).expect("a URL"), RelayStore::new(Path::new(folder)));
    let enabled =
        enable(&store, &endpoint, &factory, Patience::default(), &mut None).expect("a registration");
    let port = TcpListener::bind("127.0.0.1:0").and_then(|probe| probe.local_addr()).expect("a port").port();
    let tls = store.tls_path();
    let mut page =
        bind_local_page(&enabled.config.origin(), Some(&tls), Some(&tls), Some(port.into())).expect("a page");
    page.start(Arc::new(Repeat)).expect("threads");
    let client = |clock: akdbx::clock::Clock| {
        let reload = page.reloader();
        RelayClient::new(
            endpoint.clone(),
            enabled.config.clone(),
            store.clone(),
            port,
            Box::new(move |path| reload(path, path)),
            Some(enabled.certificate),
            ClientOptions { clock, ..Default::default() },
        )
    };
    let connected = client(akdbx::clock::Clock::wall());
    connected.start().expect("threads");
    assert!(connected.connected.wait(Duration::from_secs(10)), "a connection");
    println!("{}", spaced(&json!([enabled.created, connected.status()])));
    for line in stdin().lock().lines() {
        match line.expect("a line").as_str() {
            "renew" => {
                let due = enabled.certificate.renew_at() + 1.0;
                println!("{}", client(akdbx::clock::Clock::new(move || due)).renew_if_due());
            }
            "rotate" => {
                let rotation = rotate(&store, &factory, Patience::default()).expect("a rotation");
                println!("{}", rotation.config.name);
            }
            _ => break,
        }
    }
    connected.stop(Duration::from_secs(5));
}

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if let [mode, url, authority, folder] = &args[..] {
        assert_eq!(mode, "serve");
        return serve(url, authority, folder);
    }
    for line in stdin().lock().lines() {
        let call: Vec<Value> = serde_json::from_str(&line.expect("a line")).expect("JSON");
        println!("{}", spaced(&answer(&call)));
    }
}

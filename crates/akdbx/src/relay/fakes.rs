//! A small relay on this computer's loopback address, with its own certificate authorities, for the tests.
//!
//! It has the control API, the control and stream WebSockets and a public listener that forwards a phone's TLS
//! bytes to the broker without reading them.

use super::tls::{NetError, TlsSocket, client_config};
use super::{Endpoint, InvalidEndpoint, Patience, RelayStore, enable};
use crate::json::{Object, Value, json};
use parking_lot::{Condvar, Mutex};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, PublicKeyData, SignatureAlgorithm,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use tungstenite::handshake::derive_accept_key;
use x509_parser::prelude::{FromDer, GeneralName, ParsedExtension, X509CertificationRequest};

pub const DOMAIN: &str = "akdbx.link";
const WAIT: Duration = Duration::from_secs(10);

pub fn now() -> i64 {
    crate::clock::wall() as i64
}

/// Wait for a condition that other threads make true.
pub fn wait_until(what: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + WAIT;
    while !condition() {
        assert!(Instant::now() < deadline, "no {what}");
        thread::sleep(Duration::from_millis(5));
    }
}

/// The public key of a P-256 key, as its uncompressed point.
struct Point(Vec<u8>);

impl PublicKeyData for Point {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ECDSA_P256_SHA256
    }
}

/// A certificate authority of the tests.
pub struct Authority {
    issuer: Issuer<'static, KeyPair>,
    certificate: Certificate,
}

impl Authority {
    pub fn new(label: &str) -> Self {
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, label);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages =
            vec![KeyUsagePurpose::DigitalSignature, KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let key = KeyPair::generate().unwrap();
        let certificate = params.self_signed(&key).unwrap();
        Authority { issuer: Issuer::new(params, key), certificate }
    }

    fn sign(&self, point: Vec<u8>, names: &[&str], not_before: i64, not_after: i64) -> Certificate {
        let mut params =
            CertificateParams::new(names.iter().map(|name| name.to_string()).collect::<Vec<_>>()).unwrap();
        params.distinguished_name = DistinguishedName::new();
        let time = |seconds: i64| rcgen::date_time_ymd(1970, 1, 1) + Duration::from_secs(seconds as u64);
        params.not_before = time(not_before);
        params.not_after = time(not_after);
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        params.signed_by(&Point(point), &self.issuer).unwrap()
    }

    /// The certificate that a computer must trust (PEM).
    #[cfg(windows)]
    pub fn pem(&self) -> String {
        self.certificate.pem()
    }

    /// A certificate for the key, then the authority's own (PEM).
    pub fn chain(&self, key: &p256::SecretKey, names: &[&str], not_before: i64, not_after: i64) -> String {
        let point = key.public_key().to_sec1_bytes().to_vec();
        self.sign(point, names, not_before, not_after).pem() + &self.certificate.pem()
    }

    /// A key and a certificate chain for a name (PEM).
    pub fn pair(&self, name: &str) -> (String, String) {
        let key = super::new_key();
        let chain = self.chain(&key, &[name], now() - 86400, now() + 30 * 86400);
        (super::key_to_pem(&key).to_string(), chain)
    }

    pub fn server_config(&self, name: &str) -> Arc<ServerConfig> {
        let (key, chain) = self.pair(name);
        let chain = CertificateDer::pem_slice_iter(chain.as_bytes()).map(Result::unwrap).collect();
        let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap();
        let config = ServerConfig::builder_with_provider(super::crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .unwrap();
        Arc::new(config)
    }

    pub fn roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(self.certificate.der().clone()).unwrap();
        roots
    }

    pub fn client_config(&self) -> Arc<ClientConfig> {
        Arc::new(client_config(self.roots()))
    }
}

/// An unmasked frame header that declares `length` payload bytes.
pub fn frame_header(opcode: u8, length: u64, last: bool) -> Vec<u8> {
    let mut header = vec![if last { 0x80 } else { 0 } | opcode];
    match length {
        0..126 => header.push(length as u8),
        126..65536 => {
            header.push(126);
            header.extend((length as u16).to_be_bytes());
        }
        _ => {
            header.push(127);
            header.extend(length.to_be_bytes());
        }
    }
    header
}

fn read_exact(socket: &TlsSocket, size: usize) -> Result<Vec<u8>, NetError> {
    let mut data = vec![0; size];
    let mut done = 0;
    while done < size {
        match socket.recv(&mut data[done..])? {
            0 => return Err(NetError::HandshakeEnded),
            count => done += count,
        }
    }
    Ok(data)
}

/// The relay's side of one WebSocket.
pub struct FakeWs {
    pub socket: TlsSocket,
}

impl FakeWs {
    pub fn send(&self, opcode: u8, payload: &[u8]) -> Result<(), NetError> {
        self.socket.send(&[frame_header(opcode, payload.len() as u64, true), payload.to_vec()].concat())
    }

    pub fn send_text(&self, text: &str) {
        self.send(1, text.as_bytes()).unwrap();
    }

    pub fn close(&self, code: u16) {
        let _ = self.send(8, &code.to_be_bytes());
    }

    /// The opcode and content of the next message; 8 for a close, which is answered.
    pub fn recv(&self) -> Result<(u8, Vec<u8>), NetError> {
        loop {
            let head = read_exact(&self.socket, 2)?;
            let length = match head[1] & 0x7f {
                126 => u16::from_be_bytes(read_exact(&self.socket, 2)?.try_into().unwrap()).into(),
                127 => u64::from_be_bytes(read_exact(&self.socket, 8)?.try_into().unwrap()) as usize,
                length => length.into(),
            };
            assert!(head[0] & 0x80 != 0 && head[1] & 0x80 != 0, "the client sends whole and masked frames");
            let mask = read_exact(&self.socket, 4)?;
            let mut payload = read_exact(&self.socket, length)?;
            payload.iter_mut().zip(mask.iter().cycle()).for_each(|(byte, mask)| *byte ^= mask);
            match head[0] & 0x0f {
                10 => {}
                9 => self.send(10, &payload)?,
                8 => {
                    self.close(1000);
                    return Ok((8, payload));
                }
                opcode => return Ok((opcode, payload)),
            }
        }
    }
}

/// An error answer: status, code and wait.
pub type Refusal = (u16, &'static str, Option<u64>);

type BrokerAnswer = Box<dyn Fn(&str) -> (u16, Value) + Send>;

#[derive(Default)]
pub struct State {
    pub register_errors: Vec<Refusal>,
    pub certificate_errors: Vec<Refusal>,
    /// The broker identifier of each secret.
    registrations: HashMap<String, String>,
    pub register_calls: usize,
    /// The names in the signing requests.
    pub requested: Vec<String>,
    /// Replaces the chain in the next answers.
    pub chain: Option<Value>,
    /// The start and end of new certificates, in seconds from now.
    pub validity: Option<(i64, i64)>,
    pub reject_connects: usize,
    pub control: Option<Arc<FakeWs>>,
    pub control_connects: usize,
    pub control_messages: Vec<Value>,
    pending: HashMap<String, Option<Arc<FakeWs>>>,
    /// Changes to the registration answer.
    pub registration: Object,
    /// Without it, the relay is one that does not know the call.
    pub broker_answer: Option<BrokerAnswer>,
    /// A raw answer to a broker description call.
    pub raw_answer: Option<Vec<u8>>,
    pub redirect: Option<String>,
    pub upgrade_requests: usize,
    /// Upgrades answered with a 503 that claims a huge body and streams it.
    pub oversize_upgrades: usize,
}

pub struct FakeRelay {
    pub control_authority: Authority,
    pub page_authority: Authority,
    server: Arc<ServerConfig>,
    pub state: Mutex<State>,
    changed: Condvar,
    pub control_port: u16,
    pub public_port: u16,
}

struct Request {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn read_request(socket: &TlsSocket) -> Result<Request, NetError> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.extend(read_exact(socket, 1)?);
    }
    let head = String::from_utf8(head).unwrap();
    let mut lines = head.trim_end().split("\r\n");
    let mut words = lines.next().unwrap().split(' ');
    let (method, path) = (words.next().unwrap().to_owned(), words.next().unwrap().to_owned());
    let headers: HashMap<_, _> = lines
        .map(|line| line.split_once(": ").unwrap())
        .map(|(name, value)| (name.to_lowercase(), value.to_owned()))
        .collect();
    let length = headers.get("content-length").map_or(0, |length| length.parse().unwrap());
    let body = read_exact(socket, length)?;
    Ok(Request { method, path, headers, body })
}

fn answer(socket: &TlsSocket, status: u16, body: &Value, headers: &str) -> Result<(), NetError> {
    let body = crate::json::spaced(body);
    let head = format!(
        "HTTP/1.1 {status} Answer\r\nContent-Type: application/json\r\n{headers}Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    socket.send((head + &body).as_bytes())
}

fn refuse(socket: &TlsSocket, (status, code, retry): Refusal) -> Result<(), NetError> {
    let headers = retry.map_or(String::new(), |retry| format!("Retry-After: {retry}\r\n"));
    let mut body = json!({"error": code, "message": code.replace('_', " ")});
    if let Some(retry) = retry {
        body["retry_after"] = retry.into();
    }
    answer(socket, status, &body, &headers)
}

const UNAUTHORIZED: Refusal = (401, "unauthorized", None);

impl FakeRelay {
    pub fn start() -> Arc<Self> {
        let control_authority = Authority::new("fake relay control");
        let (control, public) =
            (TcpListener::bind("127.0.0.1:0").unwrap(), TcpListener::bind("127.0.0.1:0").unwrap());
        let relay = Arc::new(FakeRelay {
            server: control_authority.server_config(&format!("relay.{DOMAIN}")),
            control_authority,
            page_authority: Authority::new("fake page issuer"),
            state: Mutex::default(),
            changed: Condvar::new(),
            control_port: control.local_addr().unwrap().port(),
            public_port: public.local_addr().unwrap().port(),
        });
        for (listener, serve) in
            [(control, Self::serve_control as fn(&Arc<Self>, TcpStream) -> _), (public, Self::serve_public)]
        {
            let relay = relay.clone();
            thread::spawn(move || {
                for tcp in listener.incoming() {
                    let relay = relay.clone();
                    // A peer that leaves ends its own connection only.
                    thread::spawn(move || drop::<Result<(), NetError>>(serve(&relay, tcp.unwrap())));
                }
            });
        }
        relay
    }

    pub fn url(&self) -> String {
        format!("https://relay.{DOMAIN}:{}", self.control_port)
    }

    /// The endpoint for any URL, with a connection to this relay.
    pub fn endpoint_for(&self, url: &str) -> Result<Endpoint, InvalidEndpoint> {
        Ok(Endpoint {
            port: self.control_port,
            tls: Some(self.control_authority.client_config()),
            connect_host: Some("127.0.0.1".to_owned()),
            ..Endpoint::parse(url)?
        })
    }

    pub fn endpoint(&self) -> Endpoint {
        self.endpoint_for(&self.url()).unwrap()
    }

    /// Register a broker in the store and get its certificate.
    pub fn enable(&self, store: &RelayStore) -> super::Enabled {
        enable(store, &self.endpoint(), &|url| self.endpoint_for(url), Patience::default(), &mut None)
            .unwrap()
    }

    fn broker(&self, request: &Request) -> Option<String> {
        let secret = request.headers.get("authorization")?.strip_prefix("Bearer ")?;
        self.state.lock().registrations.get(secret).cloned()
    }

    fn serve_control(self: &Arc<Self>, tcp: TcpStream) -> Result<(), NetError> {
        let tls = ServerConnection::new(self.server.clone()).unwrap().into();
        let socket = TlsSocket::handshake(tcp, tls, Duration::from_secs(30))?;
        let request = read_request(&socket)?;
        let result = match (request.method.as_str(), request.path.as_str()) {
            ("POST", "/api/v1/register") => self.register(&socket, &request),
            ("POST", "/api/v1/certificate") => self.certificate(&socket, &request),
            ("GET", "/api/v1/broker") => self.describe(&socket, &request),
            ("GET", "/api/v1/connect") => return self.upgrade(socket, &request, None),
            ("GET", path) if path.starts_with("/api/v1/stream/") => {
                return self.upgrade(socket, &request, path.strip_prefix("/api/v1/stream/"));
            }
            _ => refuse(&socket, (404, "not_found", None)),
        };
        socket.abort();
        result
    }

    fn upgrade(&self, socket: TlsSocket, request: &Request, stream: Option<&str>) -> Result<(), NetError> {
        let ws = Arc::new(FakeWs { socket });
        let socket = &ws.socket;
        let broker = self.broker(request);
        {
            let mut state = self.state.lock();
            state.upgrade_requests += 1;
            if state.oversize_upgrades > 0 {
                state.oversize_upgrades -= 1;
                drop(state);
                socket.send(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 1073741824\r\n\r\n")?;
                for _ in 0..64 {
                    socket.send(&[b'x'; 65536])?;
                }
                return Ok(());
            }
            if let Some(target) = &state.redirect {
                let path = &request.path;
                let answer =
                    format!("HTTP/1.1 302 Found\r\nLocation: {target}{path}\r\nContent-Length: 0\r\n\r\n");
                return socket.send(answer.as_bytes());
            }
            let known = stream.is_none_or(|stream| state.pending.contains_key(stream));
            if broker.is_none() || !known || stream.is_none() && state.reject_connects > 0 {
                state.reject_connects = state.reject_connects.saturating_sub(1);
                return refuse(socket, UNAUTHORIZED);
            }
            assert!(!request.headers.contains_key("origin"));
            let accept = derive_accept_key(request.headers["sec-websocket-key"].as_bytes());
            // Known before the client reads the answer, and no other frame goes out before the answer.
            socket.send(
                format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
                     Sec-WebSocket-Accept: {accept}\r\n\r\n"
                )
                .as_bytes(),
            )?;
            socket.set_timeout(Duration::from_secs(60))?;
            match stream {
                Some(stream) => drop(state.pending.insert(stream.to_owned(), Some(ws.clone()))),
                None => {
                    state.control = Some(ws.clone());
                    state.control_connects += 1;
                }
            }
            self.changed.notify_all();
        }
        if stream.is_none() {
            while let Ok((1, message)) = ws.recv() {
                self.state.lock().control_messages.push(serde_json::from_slice(&message).unwrap());
            }
            let mut state = self.state.lock();
            state.control.take_if(|control| Arc::ptr_eq(control, &ws));
        }
        Ok(())
    }

    pub fn control(&self) -> Arc<FakeWs> {
        self.state.lock().control.clone().expect("a connected broker")
    }

    /// Announce a stream to the broker, as the public listener does. Return the relay's side of it.
    pub fn open_stream(&self) -> Arc<FakeWs> {
        let id = crate::random::hex(16);
        self.state.lock().pending.insert(id.clone(), None);
        self.control().send_text(&json!({"type": "open", "stream": id}).to_string());
        let deadline = Instant::now() + WAIT;
        let mut state = self.state.lock();
        loop {
            if let Some(ws) = state.pending.get_mut(&id).and_then(Option::take) {
                return ws;
            }
            assert!(!self.changed.wait_until(&mut state, deadline).timed_out(), "no stream from the broker");
        }
    }

    fn serve_public(self: &Arc<Self>, mut phone: TcpStream) -> Result<(), NetError> {
        let mut hello = vec![0; 65536];
        let size = phone.read(&mut hello)?;
        let ws = self.open_stream();
        ws.send(2, &hello[..size])?;
        let upstream = {
            let (mut phone, ws) = (phone.try_clone()?, ws.clone());
            move || {
                let mut data = vec![0; 65536];
                while let Ok(count @ 1..) = phone.read(&mut data) {
                    if ws.send(2, &data[..count]).is_err() {
                        break;
                    }
                }
                ws.close(1000);
            }
        };
        thread::spawn(upstream);
        while let Ok((2, data)) = ws.recv() {
            phone.write_all(&data)?;
        }
        let _ = phone.shutdown(Shutdown::Both);
        ws.socket.abort();
        Ok(())
    }

    /// A browser's TLS connection to the public port.
    pub fn phone(&self, name: &str) -> StreamOwned<ClientConnection, TcpStream> {
        let tcp = TcpStream::connect(("127.0.0.1", self.public_port)).unwrap();
        tcp.set_read_timeout(Some(WAIT)).unwrap();
        let config = self.page_authority.client_config();
        let mut stream = StreamOwned::new(
            ClientConnection::new(config, name.to_owned().try_into().unwrap()).unwrap(),
            tcp,
        );
        stream.conn.complete_io(&mut stream.sock).unwrap();
        stream
    }

    fn register(&self, socket: &TlsSocket, request: &Request) -> Result<(), NetError> {
        let mut state = self.state.lock();
        state.register_calls += 1;
        if !state.register_errors.is_empty() {
            let refusal = state.register_errors.remove(0);
            return refuse(socket, refusal);
        }
        let body = String::from_utf8_lossy(&request.body);
        assert_eq!(body, format!(r#"{{"protocol": 1, "client": "akdbx/{}"}}"#, crate::VERSION));
        let id: String = (0..12)
            .map(|_| char::from(b"abcdefghijklmnopqrstuvwxyz234567"[crate::random::below(32) as usize]))
            .collect();
        let secret = crate::random::url_safe(32);
        let mut body = json!({"protocol": 1, "name": format!("{id}.{DOMAIN}"), "broker_id": id, "secret": secret,
                              "public_port": 8443, "future_field": true});
        for (key, value) in &state.registration {
            body[key] = value.clone();
        }
        state.registrations.insert(secret, id);
        answer(socket, 201, &body, "")
    }

    fn describe(&self, socket: &TlsSocket, request: &Request) -> Result<(), NetError> {
        let broker = self.broker(request);
        let state = self.state.lock();
        assert!(!request.headers.contains_key("content-length"));
        match (&state.raw_answer, &state.broker_answer, broker) {
            (Some(raw), _, _) => socket.send(raw),
            (_, None, _) => refuse(socket, (404, "not_found", None)),
            (_, _, None) => refuse(socket, UNAUTHORIZED),
            (_, Some(describe), Some(broker)) => {
                let (status, body) = describe(&format!("{broker}.{DOMAIN}"));
                answer(socket, status, &body, "")
            }
        }
    }

    fn certificate(&self, socket: &TlsSocket, request: &Request) -> Result<(), NetError> {
        let Some(broker) = self.broker(request) else { return refuse(socket, UNAUTHORIZED) };
        let mut state = self.state.lock();
        if !state.certificate_errors.is_empty() {
            let refusal = state.certificate_errors.remove(0);
            return refuse(socket, refusal);
        }
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        let (_, pem) = x509_parser::pem::parse_x509_pem(body["csr"].as_str().unwrap().as_bytes()).unwrap();
        let (_, csr) = X509CertificationRequest::from_der(&pem.contents).unwrap();
        let extensions: Vec<_> = csr.requested_extensions().unwrap().collect();
        let [ParsedExtension::SubjectAlternativeName(names)] = extensions[..] else {
            panic!("one extension")
        };
        let name = format!("{broker}.{DOMAIN}");
        assert_eq!(names.general_names, [GeneralName::DNSName(&name)]);
        let (start, end) = state.validity.unwrap_or((-300, 90 * 86400));
        let point = csr.certification_request_info.subject_pki.subject_public_key.data.to_vec();
        let chain = self.page_authority.sign(point, &[&name], now() + start, now() + end).pem()
            + &self.page_authority.certificate.pem();
        let chain = state.chain.clone().unwrap_or_else(|| chain.into());
        state.requested.push(name);
        answer(socket, 200, &json!({"certificate": chain}), "")
    }
}

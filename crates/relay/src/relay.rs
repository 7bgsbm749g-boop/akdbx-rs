//! The relay: the public listeners, the limits, and the streams between phones and brokers.

use crate::config::{Config, show_listener};
use crate::control_tls::{CHECKS, Checks, ControlTls};
use crate::hello::ClientHello;
use crate::issuer::{Issue, blocking};
use crate::limits::{Address, Counts, SlidingWindow, TokenBucket};
use crate::log::{error, info, warning};
use crate::names::{self, StreamId, broker_id_from_host};
use crate::splice::{Limits, splice};
use crate::store::{Budget, DAY, Store};
use crate::text::seconds;
use crate::tls::ControlStream;
use crate::websocket::WebSocket;
use crate::{api, http};
use parking_lot::Mutex;
use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream, lookup_host};
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout};

const NAME: &str = "akdbx_relay";
const BACKLOG: i32 = 1024;
/// The health check is for programs on the same computer, one at a time.
const HEALTH_CONNECTIONS: usize = 64;
/// The wait after the system could not give a connection, for example because all files are in use.
const ACCEPT_PAUSE: Duration = Duration::from_secs(1);
/// The streams that may wait to be announced on one control channel.
const ANNOUNCEMENTS: usize = 64;
/// How long the closing of a control connection may take when the relay stops.
pub const STOP_TIMEOUT: Duration = Duration::from_secs(2);

/// What the relay asks of a control channel from outside.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum CloseReason {
    Replaced,
    Stopping,
}

/// The current control channel of a broker.
struct Channel {
    number: u64,
    announce: mpsc::Sender<StreamId>,
    close: Option<oneshot::Sender<CloseReason>>,
}

/// The ends of a control channel that its task holds.
pub struct ChannelEnds {
    pub number: u64,
    pub announced: mpsc::Receiver<StreamId>,
    pub close: oneshot::Receiver<CloseReason>,
    /// The relay waits for the end of these when it stops.
    _open: mpsc::Sender<Infallible>,
}

/// A stream that a broker was asked to open.
struct PendingStream {
    broker_id: String,
    created: Instant,
    arrived: oneshot::Sender<BrokerStream>,
}

/// The WebSocket of a stream, with the place that its connection takes.
pub struct BrokerStream {
    pub socket: WebSocket<ControlStream>,
    pub slot: Slot,
}

struct State {
    channels: HashMap<String, Channel>,
    next_channel: u64,
    pending: HashMap<StreamId, PendingStream>,
    streams_per_broker: HashMap<String, usize>,
    total_streams: usize,
    pending_handshakes: usize,
    control_connections: usize,
    /// Phones that still take the last bytes of an ended stream.
    finishing: usize,
    handshakes_by_address: Counts,
    streams_by_address: Counts,
    control_by_address: Counts,
    finishing_by_address: Counts,
    /// New connections for names that go to brokers. The control host name has its own, larger limit.
    phone_rate: TokenBucket,
    control_rate: TokenBucket,
    stopping: bool,
}

/// What a slot counts.
enum Kind {
    Handshake,
    Control,
    Stream(String),
    Finishing,
}

/// A place in the limits. It is given back when it is dropped.
pub struct Slot {
    relay: Arc<Relay>,
    address: Address,
    kind: Kind,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let state = &mut *self.relay.state.lock();
        let (total, by_address) = match &self.kind {
            Kind::Handshake => (&mut state.pending_handshakes, &mut state.handshakes_by_address),
            Kind::Control => (&mut state.control_connections, &mut state.control_by_address),
            Kind::Finishing => (&mut state.finishing, &mut state.finishing_by_address),
            Kind::Stream(broker_id) => {
                match state.streams_per_broker.get_mut(broker_id) {
                    Some(count) if *count > 1 => *count -= 1,
                    _ => drop(state.streams_per_broker.remove(broker_id)),
                }
                (&mut state.total_streams, &mut state.streams_by_address)
            }
        };
        *total -= 1;
        by_address.release(self.address);
    }
}

/// Which rate limit paid for a connection.
#[derive(Clone, Copy, PartialEq)]
enum Charged {
    Phone,
    Control,
}

pub struct Relay {
    pub config: Arc<Config>,
    pub store: Arc<Store>,
    pub budget: Budget,
    pub issuer: Option<Arc<dyn Issue>>,
    pub control_tls: ControlTls,
    pub registrations: Mutex<SlidingWindow>,
    pub issuing: Mutex<api::Issuing>,
    pub issue_slots: Semaphore,
    state: Mutex<State>,
    started: Instant,
    open_channels: Mutex<Option<mpsc::Sender<Infallible>>>,
    /// How often the relay's own certificate is looked at.
    pub checks: Checks,
}

impl Relay {
    pub fn new(config: Arc<Config>, store: Arc<Store>, issuer: Option<Arc<dyn Issue>>) -> Self {
        let managed = config.control_files.is_none();
        Relay {
            budget: Budget {
                budget: config.cert_budget,
                hard_limit: config.cert_hard_limit,
                per_broker_week: config.certs_per_broker_week,
            },
            issuer,
            control_tls: ControlTls::new(&config.control_hostname, config.control_tls_files(), managed),
            registrations: Mutex::new(SlidingWindow::new(config.registrations_per_ip_day, DAY)),
            issuing: Mutex::default(),
            issue_slots: Semaphore::new(config.max_concurrent_issuance.min(Semaphore::MAX_PERMITS)),
            state: Mutex::new(State {
                channels: HashMap::new(),
                next_channel: 0,
                pending: HashMap::new(),
                streams_per_broker: HashMap::new(),
                total_streams: 0,
                pending_handshakes: 0,
                control_connections: 0,
                finishing: 0,
                handshakes_by_address: Counts::default(),
                streams_by_address: Counts::default(),
                control_by_address: Counts::default(),
                finishing_by_address: Counts::default(),
                phone_rate: TokenBucket::new(config.conn_rate_per_ip, config.conn_burst_per_ip),
                control_rate: TokenBucket::new(
                    config.control_conn_rate_per_ip,
                    config.control_conn_burst_per_ip,
                ),
                stopping: false,
            }),
            started: Instant::now(),
            open_channels: Mutex::new(None),
            checks: CHECKS,
            store,
            config,
        }
    }

    /// Seconds of the clock of the limits.
    pub fn clock(&self) -> f64 {
        self.started.elapsed().as_secs_f64()
    }

    fn slot(self: &Arc<Self>, address: Address, kind: Kind) -> Slot {
        Slot { relay: self.clone(), address, kind }
    }

    // Connections

    /// Take a new public connection, if the limits allow it. Otherwise it is closed here.
    fn admit(self: &Arc<Self>, tcp: TcpStream, ip: IpAddr) {
        let _ = tcp.set_nodelay(true);
        // The address is only a key of the limits. It is in no log and no file.
        let address = Address::from(ip);
        let charged = {
            let (state, now) = (&mut *self.state.lock(), self.clock());
            // The name is not known yet. The charge moves to the limit of the name later.
            let charged = if state.phone_rate.allow(address, now) {
                Charged::Phone
            } else if state.control_rate.allow(address, now) {
                Charged::Control
            } else {
                return;
            };
            if state.pending_handshakes >= self.config.max_pending_handshakes
                || !state.handshakes_by_address.acquire(address, self.config.max_handshakes_per_ip)
            {
                return;
            }
            state.pending_handshakes += 1;
            charged
        };
        let slot = self.slot(address, Kind::Handshake);
        tokio::spawn(self.clone().serve(tcp, address, slot, charged));
    }

    async fn serve(self: Arc<Self>, mut tcp: TcpStream, address: Address, slot: Slot, charged: Charged) {
        let Some((hello, name)) = self.client_hello(&mut tcp).await else { return };
        drop(slot);
        let for_control = name == self.config.control_hostname;
        if !self.move_charge(address, charged, if for_control { Charged::Control } else { Charged::Phone }) {
            return;
        }
        if for_control {
            // The two kinds of connection are separate allocations, so that neither pays for the other's size.
            Box::pin(self.control(tcp, address, hello)).await;
        } else if let Some(broker_id) = broker_id_from_host(&name, &self.config.domain) {
            Box::pin(self.stream(tcp, address, hello, broker_id)).await;
        }
    }

    /// The bytes of the ClientHello and the name in it.
    async fn client_hello(&self, tcp: &mut TcpStream) -> Option<(Vec<u8>, String)> {
        let mut hello = ClientHello::new(self.config.client_hello_max_bytes);
        let read = async {
            loop {
                let mut part = [0; 4096];
                let room = hello.room().min(part.len());
                let count = tcp.read(&mut part[..room]).await.ok().filter(|&count| count > 0)?;
                if let Some(name) = hello.feed(&part[..count]).ok()? {
                    return name;
                }
            }
        };
        let name = timeout(seconds(self.config.client_hello_timeout), read).await.ok().flatten()?;
        Some((hello.into_bytes(), name))
    }

    fn move_charge(&self, address: Address, charged: Charged, wanted: Charged) -> bool {
        if charged == wanted {
            return true;
        }
        let (state, now) = (&mut *self.state.lock(), self.clock());
        let (from, to) = match wanted {
            Charged::Control => (&mut state.phone_rate, &mut state.control_rate),
            Charged::Phone => (&mut state.control_rate, &mut state.phone_rate),
        };
        from.refund(address);
        to.allow(address, now)
    }

    /// End TLS for the control host name here and serve the control API.
    async fn control(self: Arc<Self>, tcp: TcpStream, address: Address, hello: Vec<u8>) {
        let Some(configs) = self.control_tls.configs() else { return };
        {
            let state = &mut *self.state.lock();
            if state.control_connections >= self.config.max_control_connections
                || !state.control_by_address.acquire(address, self.config.max_control_connections_per_ip)
            {
                return;
            }
            state.control_connections += 1;
        }
        let slot = self.slot(address, Kind::Control);
        let Some(stream) = crate::tls::accept(tcp, hello, &configs).await else { return };
        drop(configs);
        api::serve(self, stream, address, slot).await;
    }

    // Streams

    /// Ask the broker to open a stream for this phone, and pass the bytes on.
    async fn stream(self: Arc<Self>, phone: TcpStream, address: Address, hello: Vec<u8>, broker_id: String) {
        let Some((slot, stream)) = self.open_stream(address, broker_id).await else { return };
        let limits = Limits {
            idle: seconds(self.config.stream_idle_timeout),
            first_byte: seconds(self.config.stream_first_byte_timeout),
            ping_interval: seconds(self.config.ws_ping_interval),
            pong_timeout: seconds(self.config.control_pong_timeout),
        };
        let BrokerStream { socket, slot: broker_slot } = stream;
        let (rest, close) = splice(phone, socket, hello, limits).await;
        let finishing = self.finishing_slot(address);
        let close = async {
            close.await;
            drop((slot, broker_slot));
        };
        tokio::join!(close, rest.finish(finishing.is_some()));
    }

    /// A place for a phone that takes the last bytes after its stream has ended.
    fn finishing_slot(self: &Arc<Self>, address: Address) -> Option<Slot> {
        let state = &mut *self.state.lock();
        if state.finishing >= self.config.max_streams_total
            || !state.finishing_by_address.acquire(address, self.config.max_streams_per_ip)
        {
            return None;
        }
        state.finishing += 1;
        Some(self.slot(address, Kind::Finishing))
    }

    async fn open_stream(
        self: &Arc<Self>,
        address: Address,
        broker_id: String,
    ) -> Option<(Slot, BrokerStream)> {
        let stream_id: StreamId = names::random();
        let (arrived, arrival) = oneshot::channel();
        let (slot, announce) = {
            let state = &mut *self.state.lock();
            let announce = state.channels.get(&broker_id)?.announce.clone();
            let streams = state.streams_per_broker.get(&broker_id).copied().unwrap_or(0);
            if state.total_streams >= self.config.max_streams_total
                || streams >= self.config.max_streams_per_broker
                || !state.streams_by_address.acquire(address, self.config.max_streams_per_ip)
            {
                return None;
            }
            state.total_streams += 1;
            state.streams_per_broker.insert(broker_id.clone(), streams + 1);
            let pending = PendingStream { broker_id: broker_id.clone(), created: Instant::now(), arrived };
            state.pending.insert(stream_id, pending);
            (self.slot(address, Kind::Stream(broker_id)), announce)
        };
        // One deadline for the announcement, which waits while the broker does not read, and for the stream.
        let open = async {
            announce.send(stream_id).await.ok()?;
            arrival.await.ok()
        };
        let stream = timeout(seconds(self.config.stream_open_timeout), open).await.ok().flatten();
        self.state.lock().pending.remove(&stream_id);
        stream.map(|stream| (slot, stream))
    }

    /// Whether the broker was asked for this stream and has not opened it.
    pub fn is_pending(&self, stream_id: &StreamId, broker_id: &str) -> bool {
        self.state.lock().pending.get(stream_id).is_some_and(|pending| {
            pending.broker_id == broker_id
                && !pending.arrived.is_closed()
                && pending.created.elapsed() <= seconds(self.config.stream_open_timeout)
        })
    }

    /// The place where a pending stream is awaited. A stream can be opened once.
    pub fn take_pending(&self, stream_id: &StreamId) -> Option<oneshot::Sender<BrokerStream>> {
        self.state.lock().pending.remove(stream_id).map(|pending| pending.arrived)
    }

    // Control channels

    /// Make a new control channel the current one of its broker. An older one is closed.
    pub fn add_channel(&self, broker_id: &str) -> Option<ChannelEnds> {
        let open = self.open_channels.lock().clone()?;
        let (announce, announced) = mpsc::channel(ANNOUNCEMENTS);
        let (close, closed) = oneshot::channel();
        let state = &mut *self.state.lock();
        if state.stopping {
            return None;
        }
        state.next_channel += 1;
        let number = state.next_channel;
        let channel = Channel { number, announce, close: Some(close) };
        if let Some(mut old) = state.channels.insert(broker_id.to_owned(), channel)
            && let Some(close) = old.close.take()
        {
            let _ = close.send(CloseReason::Replaced);
        }
        Some(ChannelEnds { number, announced, close: closed, _open: open })
    }

    #[cfg(test)]
    pub fn channel_number(&self, broker_id: &str) -> Option<u64> {
        self.state.lock().channels.get(broker_id).map(|channel| channel.number)
    }

    /// The numbers of handshakes, control connections, streams, finishing phones, and addresses with any of them.
    #[cfg(test)]
    pub fn counts(&self) -> [usize; 5] {
        let state = self.state.lock();
        let tables = [
            &state.handshakes_by_address,
            &state.control_by_address,
            &state.streams_by_address,
            &state.finishing_by_address,
        ];
        let addresses = tables.iter().map(|table| table.len()).sum();
        [state.pending_handshakes, state.control_connections, state.total_streams, state.finishing, addresses]
    }

    pub fn remove_channel(&self, broker_id: &str, number: u64) {
        let state = &mut *self.state.lock();
        if state.channels.get(broker_id).is_some_and(|channel| channel.number == number) {
            state.channels.remove(broker_id);
        }
    }

    // The relay's own certificate

    /// Keep the certificate of the control host name current.
    async fn keep_control_certificate(self: Arc<Self>) {
        const NAME: &str = "akdbx_relay.controltls";
        let tls = &self.control_tls;
        if tls.managed && self.issuer.is_none() {
            if tls.configs().is_none() {
                warning!(
                    NAME,
                    "no control certificate and issuance is not configured: the control API is unavailable"
                );
            }
            return;
        }
        let mut delay = self.checks.retry_min;
        loop {
            let now = || self.store.now() as i64;
            let updated = if !tls.managed {
                self.reload_control_files().await
            } else if tls.needs_certificate(now()) {
                api::obtain_control_certificate(&self).await
            } else {
                Ok(())
            };
            let wait = match updated {
                Ok(()) => {
                    delay = self.checks.retry_min;
                    tls.next_check(now(), self.checks)
                }
                Err(error) => {
                    warning!(NAME, "control certificate update failed: {error}");
                    let wait = delay;
                    delay = (delay * 2.0).min(self.checks.retry_max);
                    wait
                }
            };
            sleep(seconds(wait)).await;
        }
    }

    async fn reload_control_files(self: &Arc<Self>) -> Result<(), String> {
        let relay = self.clone();
        blocking(move || {
            if relay.control_tls.files_changed() {
                relay.control_tls.load(relay.store.now() as i64)?;
                info!("akdbx_relay.controltls", "reloaded the control certificate");
            }
            Ok(())
        })
        .await
    }
}

/// A started relay.
pub struct Running {
    pub relay: Arc<Relay>,
    tasks: JoinSet<()>,
    channels_ended: mpsc::Receiver<Infallible>,
    #[cfg(test)]
    pub public: SocketAddr,
    #[cfg(test)]
    pub health: Option<SocketAddr>,
}

/// Why the relay did not start.
#[derive(Debug)]
pub enum StartError {
    /// The operator's certificate files are not usable.
    Certificate(String),
    Other(String),
}

fn listen(address: SocketAddr) -> io::Result<TcpListener> {
    let socket = socket2::Socket::new(socket2::Domain::for_address(address), socket2::Type::STREAM, None)?;
    // On Windows this option would let another program take the same port.
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    if address.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.bind(&address.into())?;
    socket.listen(BACKLOG)?;
    socket.set_nonblocking(true)?;
    TcpListener::from_std(socket.into())
}

/// Listen on every address of the host. An address family that this computer does not have is left out.
async fn listen_on(host: &str, port: i64) -> Result<Vec<TcpListener>, StartError> {
    let shown = show_listener(host, port);
    let failed = |error: io::Error| StartError::Other(format!("could not listen on {shown}: {error}"));
    let number = u16::try_from(port).map_err(|_| failed(io::ErrorKind::InvalidInput.into()))?;
    let addresses: HashSet<SocketAddr> = lookup_host((host, number)).await.map_err(failed)?.collect();
    let mut listeners = Vec::new();
    for address in addresses {
        match listen(address) {
            Ok(listener) => listeners.push(listener),
            Err(error)
                if error.kind() == io::ErrorKind::AddrNotAvailable
                    || error.kind() == io::ErrorKind::Unsupported
                    || is_missing_family(&error) =>
            {
                warning!(NAME, "could not listen on {shown}: {error}");
            }
            Err(error) => return Err(failed(error)),
        }
    }
    Ok(listeners)
}

/// Whether the system has no IPv6 (or IPv4) at all.
fn is_missing_family(error: &io::Error) -> bool {
    const CODE: i32 = if cfg!(target_os = "linux") {
        97
    } else if cfg!(windows) {
        10047
    } else {
        47
    };
    error.raw_os_error() == Some(CODE)
}

/// Give every connection of the listener to `take`.
async fn accept(listener: TcpListener, take: impl Fn(TcpStream, IpAddr)) {
    loop {
        match listener.accept().await {
            Ok((tcp, peer)) => take(tcp, peer.ip()),
            // The client went away before it was accepted.
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(error) => {
                error!(NAME, "could not accept a connection: {error}");
                sleep(ACCEPT_PAUSE).await;
            }
        }
    }
}

impl Running {
    pub async fn start(relay: Relay) -> Result<Self, StartError> {
        let (open, channels_ended) = mpsc::channel(1);
        *relay.open_channels.lock() = Some(open);
        let relay = Arc::new(relay);
        let mut tasks = JoinSet::new();
        if let Some(issuer) = relay.issuer.clone()
            && let Some(wait) = issuer.cleanup().await
        {
            tasks.spawn(async move {
                sleep(wait).await;
                issuer.recheck().await;
            });
        }
        let now = relay.store.now() as i64;
        relay.control_tls.load(now).map_err(StartError::Certificate)?;

        let config = relay.config.clone();
        let mut health = None;
        if !config.health_host.is_empty() {
            for listener in listen_on(&config.health_host, config.health_port).await? {
                health = health.or(listener.local_addr().ok());
                let (relay, places) = (relay.clone(), Arc::new(Semaphore::new(HEALTH_CONNECTIONS)));
                tasks.spawn(accept(listener, move |tcp, _| {
                    let Ok(place) = places.clone().try_acquire_owned() else { return };
                    let _ = tcp.set_nodelay(true);
                    let relay = relay.clone();
                    tokio::spawn(async move {
                        api::serve_health(relay, http::Connection::new(tcp)).await;
                        drop(place);
                    });
                }));
            }
        }
        let mut public = Vec::new();
        for host in &config.public_hosts {
            public.extend(listen_on(host, config.public_port).await?);
        }
        let address = public.first().and_then(|listener| listener.local_addr().ok());
        let Some(address) = address else {
            return Err(StartError::Other("there is no public address to listen on".into()));
        };
        for (host, port) in &config.public_extra_listen {
            public.extend(listen_on(host, *port).await?);
        }
        for listener in public {
            let relay = relay.clone();
            tasks.spawn(accept(listener, move |tcp, ip| relay.admit(tcp, ip)));
        }
        tasks.spawn(relay.clone().keep_control_certificate());

        let health_text =
            health.map_or("off".into(), |address| format!("{} port {}", config.health_host, address.port()));
        info!(
            NAME,
            "akdbx relay {} listening: public {} port {} (control API at https://{}:{}), health {health_text}",
            env!("CARGO_PKG_VERSION"),
            config.public_hosts.join(","),
            address.port(),
            config.control_hostname,
            config.advertised_port
        );
        if !config.public_extra_listen.is_empty() {
            let extra: Vec<String> =
                config.public_extra_listen.iter().map(|(host, port)| show_listener(host, *port)).collect();
            info!(NAME, "also listening on {}", extra.join(", "));
        }
        Ok(Running {
            relay,
            tasks,
            channels_ended,
            #[cfg(test)]
            public: address,
            #[cfg(test)]
            health,
        })
    }

    /// Stop listening, tell the brokers, and end. Connections end with the runtime.
    pub async fn stop(mut self) {
        self.tasks.shutdown().await;
        let channels = {
            let state = &mut *self.relay.state.lock();
            state.stopping = true;
            std::mem::take(&mut state.channels)
        };
        for close in channels.into_values().filter_map(|channel| channel.close) {
            let _ = close.send(CloseReason::Stopping);
        }
        *self.relay.open_channels.lock() = None;
        // Ends when the task of every channel has ended.
        let _ = timeout(STOP_TIMEOUT * 2, self.channels_ended.recv()).await;
    }
}

//! Streams from phones to brokers.

use super::*;
use socket2::{Domain, SockRef, Socket, Type};

/// A phone, the control channel, and the stream that the relay asked for.
async fn open(bench: &Bench, broker: &Registered) -> (TcpStream, Channel, Channel) {
    let mut channel = bench.channel(broker).await;
    let phone = bench.phone(&broker.name).await;
    let stream = join(bench, broker, &mut channel).await;
    (phone, channel, stream)
}

type Channel = Peer<TlsStream<TcpStream>>;

/// Open the stream that the relay asks for next and take the ClientHello.
async fn join(bench: &Bench, broker: &Registered, channel: &mut Channel) -> Channel {
    let id = channel.asked().await;
    let mut stream = bench.websocket(broker, &format!("/api/v1/stream/{id}")).await;
    assert_eq!(stream.frame().await, (2, client_hello(&broker.name)));
    stream
}

async fn end_of(bench: &Bench) {
    wait_until("the end of the streams", || bench.relay().counts()[2] == 0).await;
}

/// A connection with a receive buffer that is small, so that data waits in the relay.
async fn small_buffer(bench: &Bench) -> TcpStream {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
    socket.set_recv_buffer_size(4096).unwrap();
    socket.connect(&bench.running.public.into()).unwrap();
    socket.set_nonblocking(true).unwrap();
    TcpStream::from_std(socket.into()).unwrap()
}

#[tokio::test]
async fn names_without_a_broker_are_closed() {
    let bench = Bench::start(&[]).await;
    let offline = bench.register().await;
    for name in [&offline.name, "zzzzzzzzzzzz.akdbx.link", "www.akdbx.link", "example.com"] {
        assert!(is_dropped(bench.phone(name).await).await);
    }
    let mut phone = bench.tcp().await;
    phone.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await.unwrap();
    assert!(is_dropped(phone).await);
    assert_eq!(bench.relay().counts(), [0; 5]);
}

#[tokio::test]
async fn an_unfinished_client_hello_is_closed() {
    let bench = Bench::start(&[("CLIENT_HELLO_TIMEOUT", "0.3")]).await;
    let mut phone = bench.tcp().await;
    phone.write_all(&client_hello("abcdefghijkl.akdbx.link")[..10]).await.unwrap();
    let started = Instant::now();
    assert!(is_dropped(phone).await);
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn a_stream_belongs_to_its_broker_and_opens_once() {
    let bench = Bench::start(&[]).await;
    let (broker, other) = (bench.register().await, bench.register().await);
    let mut channel = bench.channel(&broker).await;
    let mut phone = bench.phone(&broker.name).await;
    let id = channel.asked().await;
    assert_eq!(id.len(), 32);
    let path = format!("/api/v1/stream/{id}");
    let refused = async |header: String| bench.api("GET", &path, &[&header], "").await.status;
    assert_eq!(refused(other.authorization()).await, 404);
    assert_eq!(refused(format!("Authorization: Bearer {}", "x".repeat(43))).await, 401);
    let mut stream = bench.websocket(&broker, &path).await;
    assert_eq!(stream.frame().await, (2, client_hello(&broker.name)));
    assert_eq!(refused(broker.authorization()).await, 404);
    // The bytes pass both ways unchanged.
    stream.binary(b"\x16\x03\x03from-broker").await;
    let mut data = [0; 14];
    phone.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"\x16\x03\x03from-broker");
    phone.write_all(b"from-phone").await.unwrap();
    assert_eq!(stream.frame().await, (2, b"from-phone".to_vec()));
    // The end of the phone ends the stream.
    drop(phone);
    assert_eq!(stream.closed().await.0, 1000);
    stream.close(1000).await;
    end_of(&bench).await;
}

#[tokio::test]
async fn many_streams_pass_at_once() {
    let bench = Bench::start(&[("MAX_HANDSHAKES_PER_IP", "64")]).await;
    let broker = bench.register().await;
    let mut channel = bench.channel(&broker).await;
    // The usual limits hold for a browser and a broker at one address.
    let phones: Vec<_> = futures(15, async |_| bench.phone(&broker.name).await).await;
    for mut phone in phones {
        let mut stream = join(&bench, &broker, &mut channel).await;
        stream.binary(b"page").await;
        stream.close(1000).await;
        assert_eq!(read_all(&mut phone).await, b"page");
    }
    end_of(&bench).await;
}

async fn futures<T>(count: usize, make: impl AsyncFn(usize) -> T) -> Vec<T> {
    let mut all = Vec::new();
    for number in 0..count {
        all.push(make(number).await);
    }
    all
}

#[tokio::test]
async fn text_on_a_stream_is_refused() {
    let bench = Bench::start(&[]).await;
    let (phone, _channel, mut stream) = open(&bench, &bench.register().await).await;
    stream.text("text is not allowed").await;
    assert_eq!(stream.closed().await.0, 1003);
    stream.close(1003).await;
    assert!(is_dropped(phone).await);
}

#[tokio::test]
async fn a_stream_that_the_broker_does_not_open_is_closed() {
    let bench = Bench::start(&[("STREAM_OPEN_TIMEOUT", "0.3")]).await;
    let broker = bench.register().await;
    let mut channel = bench.channel(&broker).await;
    let phone = bench.phone(&broker.name).await;
    let id = channel.asked().await;
    assert!(is_dropped(phone).await);
    let path = format!("/api/v1/stream/{id}");
    assert_eq!(bench.api("GET", &path, &[&broker.authorization()], "").await.status, 404);
    end_of(&bench).await;
}

#[tokio::test]
async fn silence_ends_a_stream() {
    for (first_byte, idle, answer) in [(0.3, 30.0, false), (30.0, 0.4, true)] {
        let bench = Bench::tuned(None, &[], |config| {
            config.stream_first_byte_timeout = first_byte;
            config.stream_idle_timeout = idle;
        });
        let bench = bench.await;
        let (mut phone, _channel, mut stream) = open(&bench, &bench.register().await).await;
        if answer {
            stream.binary(b"x").await;
        }
        let started = Instant::now();
        assert_eq!(read_all(&mut phone).await.len(), usize::from(answer));
        stream.closed().await;
        assert!(started.elapsed() > millis(250) && started.elapsed() < Duration::from_secs(3));
    }
}

#[tokio::test]
async fn streams_are_limited_per_broker_and_in_total() {
    let settings =
        [("MAX_STREAMS_PER_BROKER", "2"), ("MAX_STREAMS_TOTAL", "3"), ("STREAM_OPEN_TIMEOUT", "1.5")];
    let bench = Bench::start(&settings).await;
    let (first, second) = (bench.register().await, bench.register().await);
    let _channels = [bench.channel(&first).await, bench.channel(&second).await];
    let _phones = [bench.phone(&first.name).await, bench.phone(&first.name).await];
    wait_until("two streams", || bench.relay().counts()[2] == 2).await;
    assert!(is_dropped(bench.phone(&first.name).await).await);
    let _phone = bench.phone(&second.name).await;
    wait_until("three streams", || bench.relay().counts()[2] == 3).await;
    assert!(is_dropped(bench.phone(&second.name).await).await);
    end_of(&bench).await;
}

#[tokio::test]
async fn streams_are_limited_per_address() {
    let bench = Bench::start(&[("MAX_STREAMS_PER_IP", "1"), ("STREAM_OPEN_TIMEOUT", "1")]).await;
    let broker = bench.register().await;
    let mut channel = bench.channel(&broker).await;
    let _phone = bench.phone(&broker.name).await;
    channel.asked().await;
    assert!(is_dropped(bench.phone(&broker.name).await).await);
    assert!(timeout(millis(300), channel.read_frame()).await.is_err(), "a second stream was asked for");
    drop(channel);
    wait_until("nothing", || bench.relay().counts() == [0; 5]).await;
}

#[tokio::test]
async fn new_connections_are_limited_by_rate() {
    // A connection without a name yet takes from either of the two limits.
    let settings = [
        ("CONN_RATE_PER_IP", "0.1"),
        ("CONN_BURST_PER_IP", "2"),
        ("CONTROL_CONN_RATE_PER_IP", "0.1"),
        ("CONTROL_CONN_BURST_PER_IP", "1"),
    ];
    let bench = Bench::start(&settings).await;
    let _held = [bench.tcp().await, bench.tcp().await, bench.tcp().await];
    wait_until("three handshakes", || bench.relay().counts()[0] == 3).await;
    assert!(is_dropped(bench.tcp().await).await);
    assert_eq!(bench.relay().counts()[0], 3);
}

#[tokio::test]
async fn open_handshakes_are_limited_per_address() {
    let bench = Bench::start(&[("MAX_HANDSHAKES_PER_IP", "2")]).await;
    let held = [bench.tcp().await, bench.tcp().await];
    wait_until("two handshakes", || bench.relay().counts()[0] == 2).await;
    let started = Instant::now();
    assert!(is_dropped(bench.tcp().await).await);
    assert!(started.elapsed() < Duration::from_secs(1));
    drop(held);
    wait_until("no handshake", || bench.relay().counts() == [0; 5]).await;
}

#[tokio::test]
async fn a_large_transfer_passes_both_ways() {
    let bench = Bench::start(&[]).await;
    let (phone, _channel, stream) = open(&bench, &bench.register().await).await;
    let blob: Vec<u8> = (0..2 << 20).map(|number: u32| ((number * 31) >> 7) as u8).collect();
    let (mut phone_reads, mut phone_writes) = tokio::io::split(phone);
    let (broker_reads, broker_writes) = tokio::io::split(stream.0);
    let (mut broker_reads, mut broker_writes) = (
        Peer(tokio::io::join(broker_reads, tokio::io::sink())),
        Peer(tokio::io::join(tokio::io::empty(), broker_writes)),
    );
    let up = async { phone_writes.write_all(&blob).await.unwrap() };
    let down = async {
        for part in blob.chunks(70_000) {
            broker_writes.binary(part).await;
        }
    };
    let at_broker = async {
        let mut data = Vec::new();
        while data.len() < blob.len() {
            data.extend(broker_reads.frame().await.1);
        }
        data
    };
    let at_phone = async {
        let mut data = vec![0; blob.len()];
        phone_reads.read_exact(&mut data).await.unwrap();
        data
    };
    let ((), (), at_broker, at_phone) = tokio::join!(up, down, at_broker, at_phone);
    assert!(at_broker == blob && at_phone == blob);
}

#[tokio::test]
async fn a_slow_phone_gets_every_byte_after_the_end() {
    let bench = Bench::start(&[]).await;
    let broker = bench.register().await;
    let mut channel = bench.channel(&broker).await;
    let mut phone = small_buffer(&bench).await;
    phone.write_all(&client_hello(&broker.name)).await.unwrap();
    let mut stream = join(&bench, &broker, &mut channel).await;
    let data: Vec<u8> = (0..200_000_u32).map(|number| ((number * 7) >> 3) as u8).collect();
    stream.binary(&data).await;
    stream.close(1000).await;
    // The stream ends without the phone, which reads nothing for longer than the limit of a refused stream.
    end_of(&bench).await;
    sleep(Duration::from_secs(3)).await;
    assert!(read_all(&mut phone).await == data);
    wait_until("the end", || bench.relay().counts()[3] == 0).await;
}

#[tokio::test]
async fn a_broker_that_stops_reading_gives_its_places_back() {
    let settings = [("STREAM_FIRST_BYTE_TIMEOUT", "0.5"), ("STREAM_IDLE_TIMEOUT", "30")];
    let bench = Bench::start(&settings).await;
    let broker = bench.register().await;
    let mut channel = bench.channel(&broker).await;
    let phone = bench.phone(&broker.name).await;
    let stream = join(&bench, &broker, &mut channel).await;
    SockRef::from(stream.0.get_ref().0).set_recv_buffer_size(4096).unwrap();
    assert_eq!(bench.relay().counts()[1], 2);
    // Much more than the buffers on the way to the broker hold.
    let (_phone_reads, mut phone_writes) = tokio::io::split(phone);
    let flood = tokio::spawn(async move {
        let _ = phone_writes.write_all(&vec![0x17; 16 << 20]).await;
    });
    end_of(&bench).await;
    wait_until("the connection of the broker", || bench.relay().counts()[1] == 1).await;
    flood.abort();
}

//! Run `relay` or `codename` as on a computer whose administrator set no broker, with given folders.
//!
//! The arguments are `AUTHORITY PORT RELAY_FOLDER NAME_FOLDER` and then the words of the command line. A relay URL
//! of any host leads to that port of 127.0.0.1, with the certificates of the authority. A wait is only printed.

use akdbx::broker_name::CodenameStore;
use akdbx::cli::request::Client;
use akdbx::cli::{codename, commands, relay};
use akdbx::json::{indented, indented_sorted};
use akdbx::relay::{Endpoint, Patience, RelayStore, client_config};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use std::path::Path;
use std::sync::Arc;

fn main() {
    let mut words = std::env::args_os().skip(1);
    let mut next = || words.next().expect("an argument");
    let (authority, port, relay_folder, name_folder) = (next(), next(), next(), next());
    let port = port.to_str().and_then(|port| port.parse().ok()).expect("a port");
    let args = commands::parser().parse(words).unwrap_or_else(|exit| {
        eprint!("{}", exit.error);
        std::process::exit(exit.status)
    });
    let broker = Client {
        socket: args.path("socket").expect("a socket").to_owned(),
        #[cfg(unix)]
        broker_uid: akdbx::runtime::own_uid(),
        // Accounts have no number on Windows.
        #[cfg(windows)]
        broker_uid: 0,
        unlock_origin: args.text("unlock_origin").unwrap_or("https://localhost:9443").to_owned(),
    };
    if args.word("command") == "codename" {
        let store = CodenameStore::new(Path::new(&name_folder));
        let (answer, status) = codename::answer(&args, &broker, false, &store);
        println!("{}", indented_sorted(&answer, 2));
        std::process::exit(status);
    }
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_file(authority).expect("the authority")).expect("a certificate");
    let tls = Arc::new(client_config(roots));
    let endpoint = |url: &str| {
        let connect_host = Some("127.0.0.1".to_owned());
        Ok(Endpoint { port, tls: Some(tls.clone()), connect_host, ..Endpoint::parse(url)? })
    };
    let relay = relay::Relay {
        store: RelayStore::new(Path::new(&relay_folder)),
        endpoint: &endpoint,
        patience: Patience { sleep: &|seconds| eprintln!("wait {seconds:?}"), notify: None },
        explicit_origin: args.is_set("unlock_origin"),
    };
    let (answer, status) = relay.answer(&args, &broker);
    println!("{}", indented(&answer, 2));
    std::process::exit(status);
}

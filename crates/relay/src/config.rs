//! The settings: `AKDBX_RELAY_*` environment variables (docs/relay/README.md has the full list).

use crate::names::{broker_id_from_host, is_hostname};
use crate::text;
use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub const PREFIX: &str = "AKDBX_RELAY_";
pub const LE_PRODUCTION: &str = "https://acme-v02.api.letsencrypt.org/directory";
pub const LE_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";
const CLOUDFLARE_API: &str = "https://api.cloudflare.com/client/v4";
const STATE_PATH: &str = "/var/lib/akdbx-relay/relay.sqlite3";
const ACCOUNT_KEY: &str = "/var/lib/akdbx-relay/acme-account.pem";

/// Settings from drafts with a proxy in front of the control API. A leftover value is a mistake to report.
const REMOVED: [(&str, &str); 3] = [
    ("CONTROL_HOST", "the control API is served on the public port; use AKDBX_RELAY_HEALTH_HOST"),
    ("CONTROL_PORT", "the control API is served on the public port; use AKDBX_RELAY_HEALTH_PORT"),
    ("TRUSTED_PROXY_IPS", "the relay trusts no proxy header; rate limits use the TCP peer address"),
];

#[derive(Debug, PartialEq, Eq)]
pub struct ConfigError(String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn refuse<T>(text: impl Into<String>) -> Result<T, ConfigError> {
    Err(ConfigError(text.into()))
}

pub type Environment = HashMap<String, String>;

#[derive(Clone)]
pub struct Config {
    pub domain: String,
    pub public_hosts: Vec<String>,
    pub public_port: i64,
    pub advertised_port: i64,
    /// More public listeners with the same behaviour, for example the old port while brokers move to a new one.
    pub public_extra_listen: Vec<(String, i64)>,
    /// The relay ends TLS itself for this name and serves the control API there.
    pub control_hostname: String,
    /// The operator's certificate chain and key for the control host name. Without them the relay gets its own.
    pub control_files: Option<(PathBuf, PathBuf)>,
    /// The loopback address of the plain health check. Empty turns it off.
    pub health_host: String,
    pub health_port: i64,
    pub state_path: PathBuf,

    pub acme_directory: String,
    pub acme_account_key_file: PathBuf,
    pub acme_email: String,
    pub acme_ca_bundle: Option<PathBuf>,
    pub acme_timeout: f64,
    pub dns_propagation_seconds: f64,
    /// The seconds for a whole certificate request: the wait in the queue and the order.
    pub certificate_deadline: f64,
    pub cloudflare_api: String,
    pub cloudflare_token: Zeroizing<String>,
    pub cloudflare_zone_id: String,

    pub cert_budget: usize,
    pub cert_hard_limit: usize,
    pub certs_per_broker_week: usize,
    pub max_concurrent_issuance: usize,
    pub registrations_per_ip_day: usize,

    pub max_streams_per_broker: usize,
    pub max_streams_total: usize,
    pub max_pending_handshakes: usize,
    pub max_handshakes_per_ip: usize,
    pub max_streams_per_ip: usize,
    pub max_control_connections: usize,
    pub max_control_connections_per_ip: usize,
    pub conn_rate_per_ip: f64,
    pub conn_burst_per_ip: usize,
    /// The rate for the control host name. Its burst lets one broker open all its streams at once.
    pub control_conn_rate_per_ip: f64,
    pub control_conn_burst_per_ip: usize,
    pub client_hello_timeout: f64,
    pub client_hello_max_bytes: usize,
    pub stream_open_timeout: f64,
    pub stream_first_byte_timeout: f64,
    pub stream_idle_timeout: f64,
    pub control_ping_interval: f64,
    pub control_pong_timeout: f64,
    pub ws_ping_interval: f64,

    pub log_level: String,
}

struct Reader<'a>(&'a Environment);

impl Reader<'_> {
    fn text(&self, name: &str, default: &str) -> String {
        let value = self.0.get(&format!("{PREFIX}{name}")).map_or(default, String::as_str);
        text::strip(value).to_owned()
    }

    fn integer(&self, name: &str, default: i64, minimum: i64) -> Result<i64, ConfigError> {
        let Some(value) = text::integer(&self.text(name, &default.to_string()), 10) else {
            return refuse(format!("{PREFIX}{name} must be an integer"));
        };
        if value < minimum {
            return refuse(format!("{PREFIX}{name} must be at least {minimum}"));
        }
        Ok(value)
    }

    fn count(&self, name: &str, default: i64, minimum: i64) -> Result<usize, ConfigError> {
        Ok(usize::try_from(self.integer(name, default, minimum)?).unwrap_or(usize::MAX))
    }

    fn number(&self, name: &str, default: f64, minimum: f64) -> Result<f64, ConfigError> {
        let Some(value) = text::number(&self.text(name, &default.to_string())) else {
            return refuse(format!("{PREFIX}{name} must be a number"));
        };
        if value < minimum {
            return refuse(format!("{PREFIX}{name} must be at least {minimum:?}"));
        }
        Ok(value)
    }

    fn path(&self, name: &str) -> Option<PathBuf> {
        Some(self.text(name, "")).filter(|path| !path.is_empty()).map(PathBuf::from)
    }
}

/// An IP address. An IPv6 address may name its network interface after `%`.
pub fn parse_address(host: &str) -> Option<IpAddr> {
    match host.split_once('%') {
        Some((address, zone)) if !zone.is_empty() && !zone.contains('%') => {
            address.parse().ok().filter(IpAddr::is_ipv6)
        }
        Some(_) => None,
        None => host.parse().ok(),
    }
}

/// `HOST:PORT` for an IPv4 address, `[HOST]:PORT` for an IPv6 address.
pub fn show_listener(host: &str, port: i64) -> String {
    if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") }
}

fn parse_listeners(value: &str) -> Result<Vec<(String, i64)>, ConfigError> {
    let items = value.split(',').map(text::strip).filter(|item| !item.is_empty());
    items
        .map(|item| {
            let parts = match item.strip_prefix('[') {
                Some(rest) => rest.split_once("]:"),
                None => item.rsplit_once(':'),
            };
            parts
                .filter(|(host, _)| parse_address(host).is_some())
                .and_then(|(host, port)| Some((host.to_owned(), text::integer(port, 10)?)))
                .filter(|(_, port)| (1..=65535).contains(port))
                .ok_or_else(|| {
                    let item = text::quoted(item);
                    ConfigError(format!("{PREFIX}PUBLIC_EXTRA_LISTEN: {item} is not IP:PORT or [IPv6]:PORT"))
                })
        })
        .collect()
}

fn is_loopback(host: &str) -> bool {
    parse_address(host).is_some_and(|address| address.to_canonical().is_loopback())
}

impl Config {
    pub fn from_env(environment: &Environment) -> Result<Self, ConfigError> {
        for (name, why) in REMOVED {
            if environment.contains_key(&format!("{PREFIX}{name}")) {
                return refuse(format!("{PREFIX}{name} is no longer supported: {why}"));
            }
        }
        let env = Reader(environment);
        let acme_directory = match env.text("ACME_DIRECTORY", "production") {
            name if name == "production" => LE_PRODUCTION.to_owned(),
            name if name == "staging" => LE_STAGING.to_owned(),
            url => url,
        };
        let public_port = env.integer("PUBLIC_PORT", 8443, 0)?;
        let host_name = |name, default| {
            let value = env.text(name, default).to_lowercase();
            value.trim_end_matches('.').to_owned()
        };
        let (certificate, key) = (env.path("CONTROL_CERT_FILE"), env.path("CONTROL_KEY_FILE"));
        let one_control_file = certificate.is_some() != key.is_some();
        let hosts = env.text("PUBLIC_HOSTS", "0.0.0.0,::");
        let mut config = Config {
            domain: host_name("DOMAIN", "akdbx.link"),
            public_hosts: hosts
                .split(',')
                .map(text::strip)
                .filter(|h| !h.is_empty())
                .map(str::to_owned)
                .collect(),
            public_port,
            advertised_port: env.integer(
                "ADVERTISED_PORT",
                if public_port == 0 { 8443 } else { public_port },
                1,
            )?,
            public_extra_listen: parse_listeners(&env.text("PUBLIC_EXTRA_LISTEN", ""))?,
            control_hostname: host_name("CONTROL_HOSTNAME", ""),
            control_files: certificate.zip(key),
            health_host: env.text("HEALTH_HOST", "127.0.0.1"),
            health_port: env.integer("HEALTH_PORT", 8771, 0)?,
            state_path: env.text("STATE_PATH", STATE_PATH).into(),
            acme_directory,
            acme_account_key_file: env.text("ACME_ACCOUNT_KEY_FILE", ACCOUNT_KEY).into(),
            acme_email: env.text("ACME_EMAIL", ""),
            acme_ca_bundle: env.path("ACME_CA_BUNDLE"),
            acme_timeout: env.number("ACME_TIMEOUT", 60.0, 1.0)?,
            dns_propagation_seconds: env.number("DNS_PROPAGATION_SECONDS", 10.0, 0.0)?,
            certificate_deadline: env.number("CERTIFICATE_DEADLINE", 90.0, 5.0)?,
            cloudflare_api: env.text("CLOUDFLARE_API", CLOUDFLARE_API).trim_end_matches('/').to_owned(),
            cloudflare_token: Zeroizing::new(env.text("CLOUDFLARE_API_TOKEN", "")),
            cloudflare_zone_id: env.text("CLOUDFLARE_ZONE_ID", ""),
            cert_budget: env.count("CERT_BUDGET", 40, 1)?,
            cert_hard_limit: env.count("CERT_HARD_LIMIT", 48, 1)?,
            certs_per_broker_week: env.count("CERTS_PER_BROKER_WEEK", 5, 1)?,
            max_concurrent_issuance: env.count("MAX_CONCURRENT_ISSUANCE", 2, 1)?,
            registrations_per_ip_day: env.count("REGISTRATIONS_PER_IP_DAY", 5, 1)?,
            max_streams_per_broker: env.count("MAX_STREAMS_PER_BROKER", 64, 1)?,
            max_streams_total: env.count("MAX_STREAMS_TOTAL", 2048, 1)?,
            max_pending_handshakes: env.count("MAX_PENDING_HANDSHAKES", 1024, 1)?,
            max_handshakes_per_ip: env.count("MAX_HANDSHAKES_PER_IP", 8, 1)?,
            max_streams_per_ip: env.count("MAX_STREAMS_PER_IP", 16, 1)?,
            max_control_connections: env.count("MAX_CONTROL_CONNECTIONS", 4096, 1)?,
            max_control_connections_per_ip: env.count("MAX_CONTROL_CONNECTIONS_PER_IP", 96, 2)?,
            conn_rate_per_ip: env.number("CONN_RATE_PER_IP", 10.0, 0.1)?,
            conn_burst_per_ip: env.count("CONN_BURST_PER_IP", 20, 1)?,
            control_conn_rate_per_ip: env.number("CONTROL_CONN_RATE_PER_IP", 20.0, 0.1)?,
            control_conn_burst_per_ip: env.count("CONTROL_CONN_BURST_PER_IP", 96, 1)?,
            client_hello_timeout: env.number("CLIENT_HELLO_TIMEOUT", 5.0, 0.1)?,
            client_hello_max_bytes: env.count("CLIENT_HELLO_MAX_BYTES", 16384, 512)?,
            stream_open_timeout: env.number("STREAM_OPEN_TIMEOUT", 10.0, 0.1)?,
            stream_first_byte_timeout: env.number("STREAM_FIRST_BYTE_TIMEOUT", 10.0, 0.1)?,
            stream_idle_timeout: env.number("STREAM_IDLE_TIMEOUT", 300.0, 1.0)?,
            control_ping_interval: env.number("CONTROL_PING_INTERVAL", 30.0, 0.1)?,
            control_pong_timeout: env.number("CONTROL_PONG_TIMEOUT", 60.0, 0.1)?,
            ws_ping_interval: env.number("WS_PING_INTERVAL", 30.0, 0.1)?,
            log_level: env.text("LOG_LEVEL", "INFO").to_uppercase(),
        };
        config.check(one_control_file)?;
        Ok(config)
    }

    fn check(&mut self, one_control_file: bool) -> Result<(), ConfigError> {
        if !self.domain.contains('.') || !is_hostname(&self.domain) {
            return refuse("AKDBX_RELAY_DOMAIN must be a domain name");
        }
        if self.control_hostname.is_empty() {
            self.control_hostname = format!("relay.{}", self.domain);
        }
        if !self.control_hostname.contains('.') || !is_hostname(&self.control_hostname) {
            return refuse("AKDBX_RELAY_CONTROL_HOSTNAME must be a host name");
        }
        if broker_id_from_host(&self.control_hostname, &self.domain).is_some() {
            return refuse("AKDBX_RELAY_CONTROL_HOSTNAME must not have the form of a broker name");
        }
        if one_control_file {
            return refuse(
                "set both AKDBX_RELAY_CONTROL_CERT_FILE and AKDBX_RELAY_CONTROL_KEY_FILE, or neither",
            );
        }
        if !self.health_host.is_empty() && !is_loopback(&self.health_host) {
            return refuse("AKDBX_RELAY_HEALTH_HOST must be a loopback address (or empty)");
        }
        if self.cert_hard_limit < self.cert_budget {
            return refuse("AKDBX_RELAY_CERT_HARD_LIMIT must be at least AKDBX_RELAY_CERT_BUDGET");
        }
        if self.client_hello_max_bytes > 65536 {
            return refuse("AKDBX_RELAY_CLIENT_HELLO_MAX_BYTES must be at most 65536");
        }
        Ok(())
    }

    /// The certificate chain and the private key for the control host name.
    pub fn control_tls_files(&self) -> (PathBuf, PathBuf) {
        self.control_files.clone().unwrap_or_else(|| {
            let folder = std::path::absolute(&self.state_path).unwrap_or_else(|_| self.state_path.clone());
            let folder = folder.parent().unwrap_or(Path::new("/"));
            (folder.join("control-chain.pem"), folder.join("control-key.pem"))
        })
    }

    pub fn issuance_configured(&self) -> bool {
        !self.cloudflare_token.is_empty()
            && !self.cloudflare_zone_id.is_empty()
            && !self.acme_directory.is_empty()
    }

    /// The control API URL that brokers use. Port 443 is not written.
    pub fn relay_url(&self) -> String {
        match self.advertised_port {
            443 => format!("https://{}", self.control_hostname),
            port => format!("https://{}:{port}", self.control_hostname),
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn environment(settings: &[(&str, &str)]) -> Environment {
        settings.iter().map(|(name, value)| (format!("{PREFIX}{name}"), value.to_string())).collect()
    }

    fn config(settings: &[(&str, &str)]) -> Result<Config, ConfigError> {
        Config::from_env(&environment(settings))
    }

    #[test]
    fn values_come_from_the_environment() {
        let config = config(&[
            ("ACME_DIRECTORY", "staging"),
            ("PUBLIC_HOSTS", "0.0.0.0, ::"),
            ("CERT_BUDGET", "30"),
            ("CLOUDFLARE_API_TOKEN", "tok"),
            ("CLOUDFLARE_ZONE_ID", "zone"),
            ("CONTROL_CONN_RATE_PER_IP", "5"),
            ("CONTROL_CONN_BURST_PER_IP", "200"),
        ])
        .unwrap();
        assert_eq!(config.acme_directory, LE_STAGING);
        assert_eq!(config.public_hosts, ["0.0.0.0", "::"]);
        assert_eq!((config.cert_budget, config.issuance_configured()), (30, true));
        assert_eq!((config.control_conn_rate_per_ip, config.control_conn_burst_per_ip), (5.0, 200));
    }

    #[test]
    fn the_defaults_name_the_control_host_and_its_files() {
        let own = config(&[]).unwrap();
        assert_eq!(own.control_hostname, "relay.akdbx.link");
        assert_eq!((own.health_host.as_str(), own.certificate_deadline), ("127.0.0.1", 90.0));
        assert!(own.control_conn_burst_per_ip > own.max_streams_per_broker);
        #[cfg(unix)]
        assert_eq!(
            own.control_tls_files(),
            ("/var/lib/akdbx-relay/control-chain.pem".into(), "/var/lib/akdbx-relay/control-key.pem".into())
        );
        let other =
            config(&[("DOMAIN", "Example.org."), ("HEALTH_HOST", ""), ("PUBLIC_PORT", "443")]).unwrap();
        assert_eq!((other.control_hostname.as_str(), other.health_host.as_str()), ("relay.example.org", ""));
        assert_eq!((other.advertised_port, other.relay_url().as_str()), (443, "https://relay.example.org"));
    }

    #[test]
    fn wrong_settings_are_refused() {
        for (settings, text) in [
            (&[("PUBLIC_PORT", "x")][..], "AKDBX_RELAY_PUBLIC_PORT must be an integer"),
            (&[("PUBLIC_PORT", "")], "AKDBX_RELAY_PUBLIC_PORT must be an integer"),
            (&[("HEALTH_PORT", "-1")], "AKDBX_RELAY_HEALTH_PORT must be at least 0"),
            (&[("HEALTH_HOST", "0.0.0.0")], "AKDBX_RELAY_HEALTH_HOST must be a loopback address (or empty)"),
            (
                &[("HEALTH_HOST", "localhost")],
                "AKDBX_RELAY_HEALTH_HOST must be a loopback address (or empty)",
            ),
            (
                &[("CONTROL_HOSTNAME", "abcdefghijkl.akdbx.link")],
                "AKDBX_RELAY_CONTROL_HOSTNAME must not have the form of a broker name",
            ),
            (
                &[("CONTROL_HOSTNAME", "bad_name.akdbx.link")],
                "AKDBX_RELAY_CONTROL_HOSTNAME must be a host name",
            ),
            (
                &[("CONTROL_CERT_FILE", "/x.pem")],
                "set both AKDBX_RELAY_CONTROL_CERT_FILE and AKDBX_RELAY_CONTROL_KEY_FILE, or neither",
            ),
            (&[("CERTIFICATE_DEADLINE", "1")], "AKDBX_RELAY_CERTIFICATE_DEADLINE must be at least 5.0"),
            (
                &[("CERT_BUDGET", "50"), ("CERT_HARD_LIMIT", "45")],
                "AKDBX_RELAY_CERT_HARD_LIMIT must be at least AKDBX_RELAY_CERT_BUDGET",
            ),
            (&[("DOMAIN", "localhost")], "AKDBX_RELAY_DOMAIN must be a domain name"),
            (&[("CONN_RATE_PER_IP", "0")], "AKDBX_RELAY_CONN_RATE_PER_IP must be at least 0.1"),
            (&[("ACME_TIMEOUT", "soon")], "AKDBX_RELAY_ACME_TIMEOUT must be a number"),
            (
                &[("CLIENT_HELLO_MAX_BYTES", "65537")],
                "AKDBX_RELAY_CLIENT_HELLO_MAX_BYTES must be at most 65536",
            ),
        ] {
            assert_eq!(config(settings).err().unwrap().to_string(), text);
        }
        for name in ["TRUSTED_PROXY_IPS", "CONTROL_HOST", "CONTROL_PORT"] {
            let error = config(&[(name, "127.0.0.1")]).err().unwrap().to_string();
            assert!(error.starts_with(&format!("AKDBX_RELAY_{name} is no longer supported: ")), "{error}");
        }
    }

    #[test]
    fn extra_listeners_are_addresses_with_a_port() {
        let config =
            |value| config(&[("PUBLIC_EXTRA_LISTEN", value)]).map(|config| config.public_extra_listen);
        assert_eq!(
            config("192.0.2.1:8443, [2001:db8::1]:8443").unwrap(),
            [("192.0.2.1".to_owned(), 8443), ("2001:db8::1".to_owned(), 8443)]
        );
        assert_eq!(config("").unwrap(), []);
        for bad in ["relay.example:8443", "192.0.2.1", "192.0.2.1:0", "[2001:db8::1]8443", "192.0.2.1:x"] {
            let text = format!("AKDBX_RELAY_PUBLIC_EXTRA_LISTEN: '{bad}' is not IP:PORT or [IPv6]:PORT");
            assert_eq!(config(bad).unwrap_err().to_string(), text);
        }
    }
}

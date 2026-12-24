//! The command line: `akdbx-relay`.

use crate::config::{Config, Environment, PREFIX};
use crate::issuer::{AcmeIssuer, Issue};
use crate::log::{info, set_level, warning};
use crate::relay::{Relay, Running, StartError};
use crate::store::{Store, wall_clock};
use crate::text::strip;
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

const USAGE: &str = "usage: akdbx-relay [-h] [--env-file ENV_FILE] [--check-config] [--version]\n";
const HELP: &str = "
Relay for akdbx brokers: it forwards encrypted connections without decrypting them.

options:
  -h, --help           show this help message and exit
  --env-file ENV_FILE  read AKDBX_RELAY_* settings from this file first
  --check-config       validate the configuration and exit
  --version            show program's version number and exit
";
/// The most threads for connections. A relay moves bytes, so more threads would only cost memory.
const MAX_WORKERS: usize = 8;
/// The most threads for the state file and for keys.
const MAX_BLOCKING: usize = 16;
/// How long unfinished work with the state file may take at the end.
const END_TIMEOUT: Duration = Duration::from_secs(5);

const FAILED: u8 = 1;
/// A mistake on the command line or in the settings.
const MISTAKE: u8 = 2;

#[derive(Debug, Default, PartialEq)]
struct Options {
    env_file: Option<PathBuf>,
    check_config: bool,
}

#[derive(Debug, PartialEq)]
enum Command {
    Run(Options),
    Help,
    Version,
}

/// Read the arguments. A long option may be shortened, and its value may follow after `=`.
fn parse(arguments: impl IntoIterator<Item = OsString>) -> Result<Command, String> {
    let mut arguments = arguments.into_iter();
    let mut options = Options::default();
    let mut unknown = Vec::new();
    while let Some(argument) = arguments.next() {
        let text = argument.to_string_lossy().into_owned();
        if text == "--" {
            let rest: Vec<String> =
                arguments.map(|argument| argument.to_string_lossy().into_owned()).collect();
            if !rest.is_empty() {
                unknown.push(text);
                unknown.extend(rest);
            }
            break;
        }
        let (name, value) = match text.split_once('=') {
            Some((name, value)) => (name, Some(value.to_owned())),
            None => (text.as_str(), None),
        };
        let known = ["--help", "--env-file", "--check-config", "--version"];
        let found = known.into_iter().find(|known| name.len() > 2 && known.starts_with(name));
        let option = if name == "-h" { Some("--help") } else { found };
        match (option, value) {
            (None, _) => unknown.push(text),
            (Some("--env-file"), Some(value)) => options.env_file = Some(value.into()),
            (Some("--env-file"), None) => match arguments.next().filter(|next| !is_option(next)) {
                Some(path) => options.env_file = Some(path.into()),
                None => return Err("argument --env-file: expected one argument".into()),
            },
            (Some(option), Some(value)) => {
                let option = if option == "--help" { "-h/--help" } else { option };
                let value = crate::text::quoted(&value);
                return Err(format!("argument {option}: ignored explicit argument {value}"));
            }
            (Some("--help"), None) => return Ok(Command::Help),
            (Some("--version"), None) => return Ok(Command::Version),
            (Some(_), None) => options.check_config = true,
        }
    }
    if unknown.is_empty() {
        return Ok(Command::Run(options));
    }
    Err(format!("unrecognized arguments: {}", unknown.join(" ")))
}

fn is_option(argument: &OsString) -> bool {
    let text = argument.to_string_lossy();
    text.len() > 1 && text.starts_with('-') && !text.contains(' ')
}

/// The `KEY=VALUE` lines of a systemd environment file. Nothing in them is expanded.
fn read_env_file(text: &str) -> Environment {
    let lines = text.split(['\n', '\r']).map(strip).filter(|line| !line.starts_with('#'));
    lines
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| {
            let value = strip(value);
            let quoted = ['"', '\''].into_iter().find_map(|q| value.strip_prefix(q)?.strip_suffix(q));
            (strip(key).to_owned(), quoted.unwrap_or(value).to_owned())
        })
        .collect()
}

/// The settings from the environment and, for those that it does not have, from the file.
fn environment(options: &Options) -> Result<Environment, String> {
    let mut settings = Environment::new();
    if let Some(path) = options.env_file.as_ref().filter(|path| !path.as_os_str().is_empty()) {
        let text = std::fs::read_to_string(path);
        let text = text.map_err(|error| format!("could not read {}: {error}", path.display()))?;
        settings.extend(read_env_file(&text));
    }
    let own = std::env::vars_os().filter_map(|(key, value)| {
        let key = key.into_string().ok().filter(|key| key.starts_with(PREFIX))?;
        Some((key, value.to_string_lossy().into_owned()))
    });
    settings.extend(own);
    Ok(settings)
}

fn stop(error: &str, status: u8) -> u8 {
    eprintln!("akdbx-relay: {error}");
    status
}

/// Run the program. Gives its exit status.
pub fn run(arguments: impl IntoIterator<Item = OsString>) -> u8 {
    let options = match parse(arguments) {
        Ok(Command::Run(options)) => options,
        Ok(Command::Help) => {
            print!("{USAGE}{HELP}");
            return 0;
        }
        Ok(Command::Version) => {
            println!("akdbx-relay {}", env!("CARGO_PKG_VERSION"));
            return 0;
        }
        Err(error) => {
            eprintln!("{USAGE}akdbx-relay: error: {error}");
            return MISTAKE;
        }
    };
    let config = match environment(&options) {
        Ok(environment) => Config::from_env(&environment),
        Err(error) => return stop(&error, FAILED),
    };
    let config = match config {
        Ok(config) => config,
        Err(error) => return stop(&error.to_string(), MISTAKE),
    };
    set_level(&config.log_level);
    if options.check_config {
        println!("{}", summary(&config));
        return 0;
    }
    let workers = std::thread::available_parallelism().map_or(1, usize::from).min(MAX_WORKERS);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .max_blocking_threads(MAX_BLOCKING)
        .enable_all()
        .build();
    let runtime = match runtime {
        Ok(runtime) => runtime,
        Err(error) => return stop(&error.to_string(), FAILED),
    };
    let result = runtime.block_on(serve(config));
    runtime.shutdown_timeout(END_TIMEOUT);
    match result {
        Ok(()) => 0,
        Err(StartError::Certificate(error)) => stop(&error, MISTAKE),
        Err(StartError::Other(error)) => stop(&error, FAILED),
    }
}

fn summary(config: &Config) -> String {
    let issuance = config.issuance_configured();
    let source = match (&config.control_files, issuance) {
        (Some(_), _) => "operator files",
        (None, true) => "relay-managed (ACME)",
        (None, false) => "relay-managed, but issuance is off",
    };
    format!(
        "configuration OK; certificate issuance {}; control API https://{}:{} ({source})",
        if issuance { "on" } else { "off" },
        config.control_hostname,
        config.advertised_port
    )
}

async fn serve(config: Config) -> Result<(), StartError> {
    let config = Arc::new(config);
    let store = Store::open(&config.state_path, Box::new(wall_clock));
    let store = store.map_err(|error| StartError::Other(format!("could not open the state: {error}")))?;
    let store = Arc::new(store);
    let issuer = config.issuance_configured().then(|| {
        let issuer: Arc<dyn Issue> = Arc::new(AcmeIssuer::new(config.clone(), store.clone()));
        issuer
    });
    if issuer.is_none() {
        warning!(
            "akdbx_relay",
            "certificate issuance is not configured (Cloudflare token or zone id missing)"
        );
    }
    let stopped = stop_signal().map_err(|error| StartError::Other(error.to_string()))?;
    let running = Running::start(Relay::new(config, store, issuer)).await?;
    stopped.await;
    info!("akdbx_relay", "shutting down");
    running.stop().await;
    Ok(())
}

/// Watch for a request to end from now on. The future ends with the first one.
#[cfg(unix)]
fn stop_signal() -> std::io::Result<impl Future<Output = ()>> {
    use tokio::signal::unix::{SignalKind, signal};
    let (mut interrupt, mut terminate) = (signal(SignalKind::interrupt())?, signal(SignalKind::terminate())?);
    Ok(async move {
        tokio::select! {
            _ = interrupt.recv() => {}
            _ = terminate.recv() => {}
        }
    })
}

#[cfg(windows)]
fn stop_signal() -> std::io::Result<impl Future<Output = ()>> {
    let mut interrupt = tokio::signal::windows::ctrl_c()?;
    Ok(async move {
        interrupt.recv().await;
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn command(arguments: &[&str]) -> Result<Command, String> {
        parse(arguments.iter().map(OsString::from))
    }

    #[test]
    fn arguments() {
        let run = |env_file: Option<&str>, check_config| {
            Ok(Command::Run(Options { env_file: env_file.map(PathBuf::from), check_config }))
        };
        assert_eq!(command(&[]), run(None, false));
        assert_eq!(command(&["--env-file", "a", "--check-config"]), run(Some("a"), true));
        assert_eq!(command(&["--env=a b", "--check"]), run(Some("a b"), true));
        assert_eq!(command(&["-h"]), Ok(Command::Help));
        assert_eq!(command(&["--v", "x"]), Ok(Command::Version));
        for (arguments, error) in [
            (&["x", "--check", "-y"][..], "unrecognized arguments: x -y"),
            (&["--", "x"], "unrecognized arguments: -- x"),
            (&["--env-file"], "argument --env-file: expected one argument"),
            (&["--env-file", "--check-config"], "argument --env-file: expected one argument"),
            (&["--check-config=1"], "argument --check-config: ignored explicit argument '1'"),
        ] {
            assert_eq!(command(arguments), Err(error.to_owned()));
        }
    }

    #[test]
    fn a_settings_file_has_lines_with_a_key_and_a_value() {
        let read = read_env_file("# a=b\n\n A = 'x y' \r\nB=\"1\nC=\nD='\"'\nnothing\nE=a=b\nF=\"\"\n");
        let expected = [("A", "x y"), ("B", "\"1"), ("C", ""), ("D", "\""), ("E", "a=b"), ("F", "")];
        assert_eq!(read, expected.map(|(key, value)| (key.to_owned(), value.to_owned())).into());
    }

    #[test]
    fn the_summary_names_the_source_of_the_certificate() {
        let environment = |settings: &[(&str, &str)]| crate::config::tests::environment(settings);
        let summary = |settings| summary(&Config::from_env(&environment(settings)).unwrap());
        assert_eq!(
            summary(&[]),
            "configuration OK; certificate issuance off; control API https://relay.akdbx.link:8443 \
             (relay-managed, but issuance is off)"
        );
        let issuance = [("CLOUDFLARE_API_TOKEN", "t"), ("CLOUDFLARE_ZONE_ID", "z")];
        assert!(
            summary(&issuance)
                .ends_with("issuance on; control API https://relay.akdbx.link:8443 (relay-managed (ACME))")
        );
        let files = [("CONTROL_CERT_FILE", "/c"), ("CONTROL_KEY_FILE", "/k")];
        assert!(summary(&files).ends_with("(operator files)"));
    }
}

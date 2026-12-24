//! The `akdbx` command line.

mod android;
mod android_setup;
mod approvals;
mod capture;
mod card;
pub mod codename;
pub mod commands;
mod device_code;
mod external;
mod files;
mod fill_log;
mod general;
mod http;
mod identity;
#[cfg(unix)]
pub mod isolate;
mod lifetime;
mod locate;
mod namecheap;
mod native;
mod output;
mod pairing;
mod passkey;
mod pins;
pub mod process;
mod processor;
pub mod programs;
mod receipt;
pub mod relay;
pub mod request;
#[cfg(target_os = "linux")]
mod restart;
#[cfg(all(test, target_os = "linux"))]
mod scripted;
mod secret;
#[cfg(unix)]
mod serve;
pub mod setup;
mod shell;
mod site_access;
mod sms;
mod ssh;
mod write;

use crate::args::{Exit, Matches, Value};
use crate::page_url::UrlOptions;
use crate::{cards, identities, sms as messages};
use output::{Step, Stop, finish, stop};
use request::Client;
use std::ffi::OsString;
use std::io::Write;

/// Run one command and give the status of the process.
pub fn main(words: impl IntoIterator<Item = OsString>) -> i32 {
    let words: Vec<OsString> = words.into_iter().collect();
    if let Some(status) = programs::run(&words) {
        return status;
    }
    #[cfg(unix)]
    if let Some((_, words)) = words.split_first().filter(|(first, _)| *first == isolate::account::COMMAND) {
        return isolate::account::main(words);
    }
    match commands::parser().parse(words) {
        Ok(args) => finish(run(args)),
        Err(exit) => end(&exit).0,
    }
}

/// Print the text of the parser.
fn end(exit: &Exit) -> Stop {
    let _ = std::io::stdout().write_all(exit.output.as_bytes());
    let _ = std::io::stderr().write_all(exit.error.as_bytes());
    Stop(exit.status)
}

/// Print an error with the usage of `akdbx`.
fn usage_error(message: &str) -> Stop {
    end(&commands::parser().error(message))
}

fn run(mut args: Matches) -> Step<i32> {
    let command = args.word("command").to_owned();
    if command == "create-entry" {
        let given = general::METADATA.iter().filter(|field| args.is_set(field)).count();
        if given != 0 && given != general::METADATA.len() {
            return Err(usage_error(
                "create-entry requires all of --title, --username, --url and --group, or none",
            ));
        }
    }
    if command == "extension" {
        return stop(&format!("akdbx {command} is not available in this build"));
    }
    if command == "site-access" {
        // The shared database needs no broker, vault or socket.
        return site_access::run(&args);
    }
    if command == "isolate" {
        // It makes the account of the broker, so it looks for no broker.
        return isolate(&args);
    }
    read_url_files(&mut args)?;
    locate::broker_uid(&mut args)?;
    let origin = locate::unlock_origin(&args);
    let socket_explicit = args.is_set("socket");
    let socket = locate::socket(&mut args)?;
    #[cfg(unix)]
    if command == "serve" {
        return serve::run(&args, &origin, &socket);
    }
    let client = Client {
        socket,
        // A UID outside the system's range matches no account.
        broker_uid: args.int("broker_uid").and_then(|uid| uid.try_into().ok()).unwrap_or(u32::MAX),
        unlock_origin: origin.origin,
    };
    if command == "setup" {
        let origin = origin.explicit.then(|| client.unlock_origin.clone());
        return setup::run(&args, &client, socket_explicit, origin);
    }
    match command.as_str() {
        "relay" => relay::run(&args, &client, origin.explicit),
        "codename" => codename::run(&args, &client),
        "list-native-fields" | "pin-native-target" => native::run(&args, &client),
        "subscribe-write" | "write-subscription-status" | "unsubscribe-write" => write::run(&args, &client),
        "approver" | "approve" => approvals::run(&args, &client),
        "fill-session" | "fill-log" => fill_log::run(&args, &client),
        "subscribe-pairing" | "pairing-subscription-status" | "unsubscribe-pairing" => {
            pairing::run(&args, &client)
        }
        "save-secret" => secret::run(&args, &client),
        "pin-passkey" | "passkey-result" | "commit-passkey" => passkey::run(&args, &client),
        "capture-secret" | "deliver-secret" | "capture-totp" | "commit-totp" => capture::run(&args, &client),
        "subscribe-card-save" | "card-save-subscription-status" | "unsubscribe-card-save" => {
            card::run(&args, &client)
        }
        "ssh" => ssh::run(&args, &client),
        "android" => android::run(&args, &client),
        "processors" => processor::run(&args, &client),
        "namecheap-page" | "namecheap-domains" => namecheap::run(&args, &client),
        #[cfg(unix)]
        "lock-watch" => lock_watch(&client),
        command if cards::COMMANDS.contains(&command) => card::run(&args, &client),
        command if identities::COMMANDS.contains(&command) => identity::run(&args, &client),
        command if messages::COMMANDS.contains(&command) => sms::run(&args, &client),
        _ => general::run(&args, &client),
    }
}

/// Send the lock events of this login session to a broker in its own account.
#[cfg(unix)]
fn lock_watch(client: &Client) -> Step<i32> {
    use crate::{desktop_lock, lock_watch, runtime};
    const UNAVAILABLE: &str = "akdbx lock-watch is not available in this build: it has no session helper";
    if cfg!(target_os = "macos") && client.broker_uid != runtime::own_uid() {
        return stop(UNAVAILABLE);
    }
    // The checks of the system and the account end every other run before the watch starts.
    let connect = || Err(UNAVAILABLE.to_owned());
    let helper = || std::process::Command::new("");
    let stop = desktop_lock::Stop::default();
    Ok(lock_watch::run(&client.socket, client.broker_uid, &connect, &helper, &stop))
}

#[cfg(unix)]
fn isolate(args: &Matches) -> Step<i32> {
    isolate::run(args)
}

#[cfg(not(unix))]
fn isolate(args: &Matches) -> Step<i32> {
    let error = "akdbx isolate is not available in this build for this system";
    if args.flag("json") {
        output::say(&crate::json::spaced(
            &crate::json::json!({"ok": false, "error": error, "changes": [], "notes": []}),
        ));
    } else {
        output::say(&format!("akdbx isolate: {error}"));
    }
    Ok(2)
}

/// Put the address from each `--...-url-file` into its plain option.
fn read_url_files(args: &mut Matches) -> Step<()> {
    let text = |name: &str| args.text(name).map(str::to_owned);
    let path = |name: &str| args.path(name).map(ToOwned::to_owned);
    let mut urls = UrlOptions {
        top_url: text("top_url"),
        frame_url: text("frame_url"),
        target_url: text("target_url"),
        top_url_file: path("top_url_file"),
        frame_url_file: path("frame_url_file"),
        target_url_file: path("target_url_file"),
        frame_url_sha256: None,
    };
    if let Err(error) = urls.resolve(args.word("command"), args.text("kind")) {
        return stop(&error);
    }
    for (name, value) in [
        ("top_url", urls.top_url),
        ("frame_url", urls.frame_url),
        ("target_url", urls.target_url),
        ("frame_url_sha256", urls.frame_url_sha256),
    ] {
        if let Some(value) = value {
            args.set(name, Some(Value::Text(value)));
        }
    }
    Ok(())
}

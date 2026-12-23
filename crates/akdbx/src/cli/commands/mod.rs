//! The options and arguments of every command.

mod android;
mod approvals;
mod capture;
mod card;
mod codename;
mod core;
mod extension_host;
mod fill_log;
mod identity;
mod isolate;
mod namecheap;
mod native;
mod pairing;
mod passkey;
mod processor;
mod relay;
mod secret;
mod setup;
mod site_access;
mod sms;
mod ssh;
mod types;
mod write;

use crate::args::{Arg, Parser, Refusal, Value, any_int, int};
use crate::paths;

pub fn parser() -> Parser {
    let commands = [
        card::commands(),
        pairing::commands(),
        fill_log::commands(),
        approvals::commands(),
        write::commands(),
        identity::commands(),
        extension_host::commands(),
        native::commands(),
        secret::commands(),
        capture::commands(),
        namecheap::commands(),
        passkey::commands(),
        sms::commands(),
        relay::commands(),
        codename::commands(),
        setup::commands(),
        isolate::commands(),
        android::commands(),
        site_access::commands(),
        ssh::commands(),
        processor::commands(),
        core::commands(),
    ];
    Parser::new("akdbx")
        .about("Secret-withholding AKDBX autofill broker")
        .version(crate::VERSION)
        .arg(Arg::option("--socket").of("_socket_option", types::socket))
        .arg(Arg::option("--broker-uid").int().help(
            "expected operating-system UID of the broker (Linux and macOS). Default: the administrator's \
             /etc/akdbx/client-UID.json of an isolated setup, then AKDBX_BROKER_UID, then your own UID",
        ))
        .arg(Arg::option("--unlock-origin").help(
            "deployment HTTPS origin for private pages. Order: this option, then (not for 'serve') the \
             unlock_origin of an isolated setup's trust file (Linux /etc/akdbx/client-UID.json, macOS \
             /private/etc/akdbx/client-UID.json, Windows %ProgramFiles%\\akdbx\\trust\\client-SID.json), then \
             AKDBX_UNLOCK_ORIGIN, then the origin of an enabled akdbx relay ('akdbx relay enable'), then \
             https://localhost:9443. 'serve --relay' ignores AKDBX_UNLOCK_ORIGIN and refuses this option \
             unless it is the relay origin",
        ))
        .commands("command", commands.into_iter().flatten())
}

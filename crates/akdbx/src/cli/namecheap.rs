//! `namecheap-page` and `namecheap-domains`.

use super::output::{Step, say};
use super::pins::{EXTENSION_DELIVERY, LIFETIME};
use super::request::{Call, Requests};
use crate::args::Matches;
use crate::fill_approvals::REFUSALS;
use crate::json::refused;
use crate::namecheap::{self, Command, PinReceipt};

pub fn run(args: &Matches, broker: &dyn Requests) -> Step<i32> {
    let word = |name: &str| args.word(name).to_owned();
    let command = match args.word("command") {
        "namecheap-page" => Command::Page {
            page_id: word("page_id"),
            frame_id: word("frame_id"),
            top_url: word("top_url"),
            client_ip: args.text("client_ip").map(str::to_owned),
        },
        _ => Command::Domains { handle: word("handle"), client_ip: word("client_ip") },
    };
    let receipt = PinReceipt { delivery: EXTENSION_DELIVERY, seconds: LIFETIME };
    let request = |payload| broker.call(payload, Call::default()).ok().map(Into::into);
    let (line, status) = namecheap::run(&command, &REFUSALS.map(refused), receipt, request);
    say(&line);
    Ok(status)
}

//! What the administrator and the user do after a run.

use super::*;
use crate::cli::isolate::{at_least, extension_pairing, no_cdp_note};
use crate::sink_helper;

/// The first version whose broker in its own account on Windows takes the Chrome connection of the user.
const CDP_VERSION: [u64; 3] = [0, 84, 0];

impl Isolation<'_> {
    pub(super) fn is_without_cdp(&self) -> bool {
        !at_least(&self.broker_version, CDP_VERSION)
    }

    /// `first`: no earlier run of this record reached a broker. `remind`: a changed placement took the account's access
    /// to other folders away.
    pub(super) fn next_steps(&mut self, first: bool, routes_changed: bool, remind: bool) {
        let (user, account, pipe) = (&self.names.user, &self.names.account, &self.names.pipe);
        let mut next = Vec::new();
        let earlier = self.previous.as_ref().and_then(|previous| previous.get("origin")?.as_str());
        if first || earlier != self.origin.as_deref() {
            let origin = self.origin.as_deref().unwrap_or("None");
            next.push(format!(
                "The page now opens at {origin}. Forget the old address: it is no longer used."
            ));
        }
        next.push(
            "If the unlock link later fails because the relay moved the broker to a new port, run this command again: \
             it writes the broker's new address to the trust file."
                .to_owned(),
        );
        next.push(format!("As {user}, run 'akdbx status' to get the unlock link, then unlock the vault."));
        if let Some(sinks) = self.set.sinks.as_ref().filter(|_| self.sinks.is_some()) {
            next.push(format!(
                "As {user}, in your desktop session, keep your secret sink helper running (akdbx 0.85.0 or newer): \
                 akdbx {} \"{sinks}\". Start it if it is not running (a second helper cannot take the pipe of the \
                 first); it lets the broker account deliver. After each change of {sinks}, run this command again and \
                 restart the helper.",
                sink_helper::COMMAND
            ));
        }
        if self.set.ssh_agent && !self.agent_failed {
            next.push(format!(
                "Use SSH_AUTH_SOCK={} for ssh and Git with the Windows OpenSSH client: 'akdbx ssh env --shell \
                 powershell' prints it, and 'akdbx ssh git-setup' signs commits.",
                self.set.agent_pipe
            ));
        }
        if first {
            next.push(extension_pairing("the isolated broker"));
            next.push(format!(
                "If you installed the extension's launcher with --socket, run as {user}: akdbx --socket {pipe} \
                 extension refresh"
            ));
        }
        if self.set.cdp_profile.is_some() && self.is_without_cdp() {
            next.push(format!(
                "The installed broker {} has no CDP route with a broker in its own account on Windows, so pins use \
                 the browser extension route. Run this command of akdbx 0.84.0 or newer without --wheel to install a \
                 broker with the CDP route.",
                self.broker_version
            ));
        } else if first || routes_changed {
            next.push(format!(
                "{} Window pins, native field pins and Android devices over adb are not available with a broker in \
                 its own account on Windows.",
                self.routes_note()
            ));
        }
        if first {
            next.push(
                "The broker account keeps its own SMS sources (none at its first start), not those of your own \
                 broker: add them there."
                    .to_owned(),
            );
        }
        if first || remind {
            next.push(format!(
                "Merge and admission sources and snapshot folders outside the vault folder need access for {account} \
                 (docs/windows.md, \"Broker in its own account\")."
            ));
        }
        self.next.extend(next);
        self.say_next();
    }

    fn routes_note(&self) -> String {
        let Some(profile) = &self.set.cdp_profile else { return no_cdp_note(self.set.cdp_from_flag) };
        let route = if self.set.default_route == "cdp" {
            format!("Pins use the CDP route by default, with the Chrome of {profile}.")
        } else {
            format!(
                "Pins use the browser extension route by default. With --route cdp they use the Chrome of {profile}."
            )
        };
        format!(
            "{route} Your akdbx CLI connects to that Chrome and lends the connection to the broker, so run akdbx \
             0.84.0 or newer as you."
        )
    }
}

//! The trust file of the user's programs, and the broker account's copy of the sink configuration.

use super::*;
use crate::cli::isolate::indented;
use crate::sink_helper::MAX_CONFIG;

impl Isolation<'_> {
    pub(super) fn write_trust(&mut self) -> Result<()> {
        let path = self.names.trust();
        let trust = json!({"version": 1, "broker_sid": self.account_sid, "pipe": self.names.pipe,
                           "unlock_origin": self.origin});
        let text = indented(&trust);
        match self.host.read_machine(&path) {
            Ok(data) if data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&data) == text.as_bytes() => {
                return Ok(());
            }
            Ok(_) => {}
            // A file that is missing, unsafe or no trust file is replaced.
            Err(fault) if fault.is_missing() || fault.is_rule() => {}
            Err(fault) => return Err(fault),
        }
        self.change(format!("write the trust file {path}"), |this| {
            this.host.write_machine(&path, text.as_bytes())
        })
    }

    /// Write or remove the copy of the sink configuration. A new copy restarts the broker.
    pub(super) fn write_sinks(&mut self) -> Result<()> {
        let path = self.names.sinks(&self.names.account);
        let current = match self.host.read_private(&path, MAX_CONFIG) {
            Err(fault) if fault.is_missing() => None,
            data => Some(data?),
        };
        let Some(sinks) = &self.sinks else {
            if current.is_none() {
                return Ok(());
            }
            // The service command loses its option, which restarts the broker.
            let text = format!("remove the broker's sink configuration {path}");
            return self.change(text, |this| this.host.remove_file(&path));
        };
        if current.as_ref() == Some(&sinks.data) {
            return Ok(());
        }
        let source = self.set.sinks.as_ref().map_or("", WinPath::as_str);
        let text = format!(
            "copy {source} to {path} for {} (administrators change it, the broker reads it); its sinks: {}",
            self.names.account, sinks.shown
        );
        let data = sinks.data.clone();
        self.restart_pending = true;
        self.save_record()?;
        self.change(text, |this| {
            this.host.write_account_file(&path, &data, this.account_sid.as_deref().unwrap_or_default())
        })
    }
}

//! Every answer of a run.
//!
//! A value comes from a flag, else from the earlier answer, else from a question or the default. A selection of a
//! change comes with `--yes` only from a flag of this run; at a terminal the earlier answer is the default of the
//! question.

use super::{
    ACCESS, BROWSERS, CHROMIUM_BROWSERS, End, Setup, is_chromium, read_regular, real_path, refused, text_of,
};
use crate::args::{self, repr};
use crate::json::{Value, json};
use crate::site_url::UrlParts;
use std::path::{Path, PathBuf};

/// The public key in the manifest of the Chromium build; it fixes the extension ID.
pub(super) const EXTENSION_KEY: &str = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxc7bzfI9oXFOvC2UNIVQYcoX5EZ++4YevmQbMTCKPJYgDb91uJ80Z3Kd\
     AOlAyV2inpkrCPI2LMaJuhex3+cep32fMlPDdVyMf/Q/bp0jND91nrxT1C3ZHiM52GrKBDWnjR+E8gQ1q/nQM+7g22VY53oPfae\
     hsdiTXfZxHcsz4SUkdA4efd/CZX2XXofRB1mYxKjmtm2RUG5uBFp5OHmjoj3mhLEwR8pOxyN99gxkRcsaOTCQ45HQXzjXJs124yA\
     GzXx8B9Fuebbl4bXS9E7pNc0rmz5Mriq5BciZcI/UamdIVqyTSGHSPwa+PZAC2OUd1Iv7qG7YEpnqxBbBi8GQtQIDAQAB";
pub const FIREFOX_ID: &str = "akdbx@akdbx.org";

/// An origin, with its host and port.
type ExplicitOrigin = (String, (String, u16));

/// The format of the extension in a folder: `chrome` or `firefox`.
fn extension_format(folder: &Path) -> Option<&'static str> {
    const LIMIT: u64 = 64 * 1024;
    let data =
        read_regular(&folder.join("manifest.json"), LIMIT).filter(|data| data.len() as u64 <= LIMIT)?;
    let manifest: Value = serde_json::from_slice(&data).ok()?;
    if manifest["key"] == EXTENSION_KEY {
        Some("chrome")
    } else if manifest["browser_specific_settings"]["gecko"]["id"] == FIREFOX_ID {
        Some("firefox")
    } else {
        None
    }
}

/// The name with a text after it.
fn beside(folder: &Path, suffix: &str) -> PathBuf {
    let mut name = folder.file_name().unwrap_or_default().to_owned();
    name.push(suffix);
    folder.with_file_name(name)
}

fn is_none(answer: &Option<String>) -> bool {
    answer.as_deref().is_none_or(|answer| answer.is_empty() || answer.to_lowercase() == "none")
}

impl Setup<'_> {
    /// The path with `~` as the home folder of the person whose computer this is.
    pub(super) fn expand(&self, path: &Path) -> PathBuf {
        match path.strip_prefix("~") {
            Ok(rest) => self.system.home.join(rest),
            Err(_) => crate::paths::expand_user(path),
        }
    }

    fn full_path(&self, path: &str) -> String {
        let path = self.expand(&crate::paths::clean(path.as_ref()));
        text_of(&std::path::absolute(&path).unwrap_or(path))
    }

    /// A chosen text.
    pub(super) fn chosen(&self, key: &str) -> Option<&str> {
        self.choice.get(key)?.as_str()
    }

    pub(super) fn chosen_path(&self, key: &str) -> PathBuf {
        PathBuf::from(self.chosen(key).unwrap_or_default())
    }

    pub(super) fn chosen_port(&self, key: &str) -> i64 {
        self.choice.get(key).and_then(Value::as_i64).unwrap_or_default()
    }

    pub(super) fn is_chosen(&self, key: &str) -> bool {
        self.choice.get(key) == Some(&json!(true))
    }

    pub(super) fn chosen_browsers(&self) -> Vec<String> {
        texts(self.choice.get("browsers"))
    }

    fn choose(&mut self, key: &str, value: impl Into<Value>) {
        self.choice.insert(key.to_owned(), value.into());
    }

    fn flag_text(&self, name: &str) -> Option<String> {
        self.args.path(name).map(text_of).or_else(|| self.args.text(name).map(str::to_owned))
    }

    /// A value: the flag, else the earlier saved answer.
    fn remembered(&self, key: &str, flag: Option<&str>) -> Option<String> {
        let given = flag.and_then(|flag| self.flag_text(flag));
        given.or_else(|| self.state.get(key)?.as_str().map(str::to_owned))
    }

    /// Whether the user selects a change with a flag that can also be off.
    fn selected(&mut self, key: &'static str) -> bool {
        if self.args.is_set(key) {
            return self.args.flag(key);
        }
        self.earlier(key).is_some_and(|value| value == json!(true))
    }

    /// The earlier answer of a selection, at a terminal only.
    fn earlier(&mut self, key: &'static str) -> Option<Value> {
        let earlier = self.state.get(key).cloned();
        if !self.ui.interactive {
            if earlier.is_some() {
                self.unselected.insert(key);
            }
            return None;
        }
        earlier
    }

    fn port(&self, question: &str, default: i64) -> Result<i64, End> {
        loop {
            let answer = self.ui.text(question, Some(&default.to_string()))?.unwrap_or_default();
            if let Ok(args::Value::Int(port)) = args::int(answer.as_ref()) {
                return Ok(port);
            }
            self.ui.say("  Answer a port number.");
        }
    }

    pub(super) fn collect(&mut self) -> Result<(), End> {
        self.collect_vault()?;
        self.collect_access()?;
        self.collect_certificate()?;

        let start = self.selected("start_at_login");
        let start = if self.skips("login") {
            start
        } else {
            self.ui.confirm("Start the broker at login (it starts locked)?", start)?
        };
        self.choose("start_at_login", start);
        // Only a flag changes it, without a question.
        let agent = self.selected("ssh_agent");
        self.choose("ssh_agent", agent);

        self.collect_browsers()?;
        self.collect_cdp()?;
        self.collect_capture()?;

        let link = self.selected("link_skill");
        let link = if self.skips("skill") {
            link
        } else {
            let question = "Link the akdbx skill into your agent skills folders?";
            self.ui.confirm(question, link || self.ui.interactive)?
        };
        self.choose("link_skill", link);
        let given: Vec<String> = self.args.list("skill_dir").iter().filter_map(path_text).collect();
        let folders = if given.is_empty() { texts(self.state.get("skill_dirs")) } else { given };
        let folders: Vec<_> = folders.iter().map(|folder| self.full_path(folder)).collect();
        self.choose("skill_dirs", if folders.is_empty() { Value::Null } else { json!(folders) });
        Ok(())
    }

    fn collect_vault(&mut self) -> Result<(), End> {
        let asks = !self.skips("vault");
        let mut vault = self.remembered("vault", Some("vault"));
        if asks {
            vault = self.ui.text("Vault: path of your existing .kdbx file", vault.as_deref())?;
        }
        self.choose("vault", vault.filter(|vault| !vault.is_empty()).map(|vault| self.full_path(&vault)));
        let mut keyfile =
            self.remembered("keyfile", Some("keyfile")).filter(|_| !self.args.flag("no_keyfile"));
        if asks && self.ui.interactive {
            let question = "Key file of the vault ('none' if it has none)";
            let shown = keyfile.as_deref().filter(|keyfile| !keyfile.is_empty()).unwrap_or("none");
            keyfile = Some(self.ui.text(question, Some(shown))?).filter(|answer| !is_none(answer)).flatten();
        }
        self.choose(
            "keyfile",
            keyfile.filter(|keyfile| !keyfile.is_empty()).map(|keyfile| self.full_path(&keyfile)),
        );
        Ok(())
    }

    fn collect_access(&mut self) -> Result<(), End> {
        let known = |access: &String| ACCESS.iter().any(|(key, _)| key == access);
        let mut access = self.remembered("access", Some("access")).filter(known).unwrap_or("local".into());
        if !self.skips("access") {
            if self.ui.interactive {
                self.ui.say("How will you open the private page?");
            }
            access = self.ui.choose("Access", &ACCESS, &access)?;
        }
        self.choose("access", access.as_str());
        if !["tailscale", "tunnel"].contains(&access.as_str()) {
            return Ok(());
        }
        if let Some((origin, (name, port))) = self.explicit_origin()? {
            // The explicit origin names the tailnet host and port; a different flag cannot work.
            let given_port = self.args.int("tailnet_port").map(|port| port.to_string());
            for (flag, value, given) in [
                ("--tailscale-name", name.clone(), self.args.text("tailscale_name").map(str::to_owned)),
                ("--tailnet-port", port.to_string(), given_port),
            ] {
                if let Some(given) = given
                    && given.trim_end_matches('.').to_lowercase() != value
                {
                    return refused(format!(
                        "{flag} {given} does not match the explicit unlock origin {origin} (it names {value}); give \
                         one of them only"
                    ));
                }
            }
            self.choose("tailscale_name", name);
            self.choose("tailnet_port", port);
        } else {
            let name = self.ui.text(
                "This computer's full MagicDNS name, for example node.tailnet.ts.net (tailscale status --json shows \
                 it as Self.DNSName; omit the final dot)",
                self.remembered("tailscale_name", Some("tailscale_name")).as_deref(),
            )?;
            self.choose("tailscale_name", name);
            let same = self.state.get("access") == Some(&json!(access));
            let saved = self.state.get("tailnet_port").filter(|_| same).and_then(Value::as_i64);
            let default = if access == "tailscale" { 9443 } else { 8443 };
            let port = self.args.int("tailnet_port").filter(|port| *port != 0);
            let port = port.or(saved.filter(|port| *port != 0)).unwrap_or(default);
            let port = self.port("Tailnet HTTPS port", port)?;
            self.choose("tailnet_port", port);
        }
        let saved = self.state.get("local_port").and_then(Value::as_i64);
        let port = self.args.int("local_port").or(saved).unwrap_or(9444);
        let port = self.port("Loopback port of the broker", port)?;
        self.choose("local_port", port);
        Ok(())
    }

    /// The explicit unlock origin with its host and port.
    fn explicit_origin(&self) -> Result<Option<ExplicitOrigin>, End> {
        let Some(origin) = self.broker.origin.clone() else { return Ok(None) };
        let parts = UrlParts::parse(&origin).and_then(|parts| Ok((parts.port()?, parts)));
        let Ok((port, parts)) = parts else {
            return refused(format!("the explicit unlock origin {} is not a URL", repr(&origin)));
        };
        match parts.hostname().filter(|host| parts.scheme == "https" && !host.is_empty()) {
            Some(host) => {
                let host = host.trim_end_matches('.').to_lowercase();
                Ok(Some((origin, (host, port.filter(|port| *port != 0).unwrap_or(443)))))
            }
            None => {
                refused(format!("the explicit unlock origin {} is not an https:// origin", repr(&origin)))
            }
        }
    }

    fn collect_certificate(&mut self) -> Result<(), End> {
        let mut files = ["tls_cert", "tls_key"].map(|name| self.flag_text(name));
        if files[0].is_some() != files[1].is_some() {
            return refused(
                "give --tls-cert and --tls-key together (the certificate and its private key), or neither",
            );
        }
        if files[0].is_none() {
            files = ["tls_cert", "tls_key"].map(|name| self.remembered(name, None));
        }
        if files[0].is_some() != files[1].is_some() {
            return refused(format!(
                "the saved answers in {} name only one of the certificate and its key: give --tls-cert and --tls-key",
                self.state_path().display()
            ));
        }
        let [default_cert, default_key] = self.default_tls().map(|path| text_of(&path));
        let [cert, key] = files;
        self.choose("tls_cert", self.full_path(&cert.unwrap_or(default_cert)));
        self.choose("tls_key", self.full_path(&key.unwrap_or(default_key)));
        Ok(())
    }

    fn collect_browsers(&mut self) -> Result<(), End> {
        let mut browsers = Vec::new();
        if !self.args.flag("no_extension") {
            browsers = self.args.texts("browser").into_iter().map(str::to_owned).collect();
            if browsers.is_empty() {
                browsers = texts(self.earlier("browsers").as_ref());
            }
        }
        let is_known = |browser: &String| BROWSERS.contains(&browser.as_str());
        browsers.retain(is_known);
        if !self.skips("fill") && self.ui.interactive {
            self.ui.say(if self.macos() {
                "Fill route. Select the extension host for your browser."
            } else {
                "Fill route. The extension route works in your everyday browser and is preferred; the CDP route needs \
                 a browser profile with a debugging port."
            });
            let found = self.tools.get("browsers").and_then(Value::as_object);
            let detected =
                BROWSERS.iter().filter(|name| found.is_some_and(|found| found.contains_key(**name)));
            let detected: Vec<_> = detected.copied().collect();
            let default = if browsers.is_empty() { detected.join(",") } else { browsers.join(",") };
            let question = format!(
                "Browsers for the extension route ({}; comma-separated; 'none')",
                BROWSERS.join(", ")
            );
            let default = if default.is_empty() { "none" } else { &default };
            let answer = self.ui.text(&question, Some(default))?.unwrap_or_default();
            let names = answer.split(',').map(|name| crate::text::strip(name).to_owned());
            browsers = names.filter(|name| !name.is_empty() && answer.to_lowercase() != "none").collect();
            for name in browsers.iter().filter(|name| !is_known(name)) {
                self.ui.say(&format!("  Ignored unknown browser {}.", repr(name)));
            }
            browsers.retain(is_known);
        }
        let mut once: Vec<String> = Vec::new();
        for browser in browsers {
            if !once.contains(&browser) {
                once.push(browser);
            }
        }
        let (chromium, firefox) =
            (once.iter().any(|name| is_chromium(name)), once.iter().any(|name| name == "firefox"));
        self.choose("browsers", once);

        let mut chrome_folder = self.remembered_extension_folder("chrome");
        let mut firefox_folder = self.remembered_extension_folder("firefox");
        if let Some(folder) = self.args.path("extension_dir") {
            let folder = crate::paths::absolute(&self.expand(folder));
            if chromium || !firefox {
                chrome_folder = Some(folder.clone());
            }
            if firefox {
                firefox_folder = Some(if chromium { beside(&folder, "-firefox") } else { folder });
            }
        }
        // The manifest tells the format of an existing folder. Only a selected format without a folder gets a
        // default one.
        if chromium && chrome_folder.is_none() {
            chrome_folder = Some(self.default_extension_folder("chrome", firefox_folder.as_deref())?);
        }
        if firefox && firefox_folder.is_none() {
            firefox_folder = Some(self.default_extension_folder("firefox", chrome_folder.as_deref())?);
        }
        self.choose("extension_dir", chrome_folder.as_deref().map(text_of));
        self.choose("firefox_extension_dir", firefox_folder.as_deref().map(text_of));
        Ok(())
    }

    fn remembered_extension_folder(&self, browser: &'static str) -> Option<PathBuf> {
        let key = if browser == "firefox" { "firefox_extension_dir" } else { "extension_dir" };
        let folder = PathBuf::from(self.remembered(key, None).filter(|folder| !folder.is_empty())?);
        // Saved answers can name an unused folder. A known build on disk counts more than a saved answer for the
        // other format.
        extension_format(&folder).is_none_or(|format| format == browser).then_some(folder)
    }

    fn default_extension_folder(&self, browser: &'static str, other: Option<&Path>) -> Result<PathBuf, End> {
        let base = self.data_folder("extension");
        let name = if browser == "chrome" { "chromium" } else { "firefox" };
        let mut folder = if browser == "chrome" || extension_format(&base) == Some("firefox") {
            base.clone()
        } else {
            beside(&base, "-firefox")
        };
        for number in 1..=100 {
            let taken = other.is_some_and(|other| real_path(&folder) == real_path(other));
            if !taken && extension_format(&folder).is_none_or(|format| format == browser) {
                return Ok(folder);
            }
            let suffix = if number == 1 { String::new() } else { format!("-{number}") };
            folder = beside(&base, &format!("-{name}{suffix}"));
        }
        refused("no separate default extension folder is available; give --extension-dir")
    }

    fn collect_cdp(&mut self) -> Result<(), End> {
        let mut profile = None;
        if !self.args.flag("no_cdp") {
            profile = self.flag_text("cdp_profile");
            if profile.is_none() {
                profile = self.earlier("cdp_profile").and_then(|value| value.as_str().map(str::to_owned));
            }
        }
        profile = profile.filter(|profile| !profile.is_empty());
        if self.macos() {
            if profile.is_some() {
                return refused(
                    "guided setup does not configure the CDP route on macOS; omit --cdp-profile, then start the broker \
                     with --password-browser-profile yourself (docs/macos.md, section Chromium CDP)",
                );
            }
        } else if !self.skips("fill") && self.ui.interactive {
            let question = "Private Chromium profile folder for the CDP route ('none' to skip)";
            let answer = self.ui.text(question, Some(profile.as_deref().unwrap_or("none")))?;
            profile = Some(answer).filter(|answer| !is_none(answer)).flatten();
        }
        self.choose("cdp_profile", profile.map(|profile| self.full_path(&profile)));
        Ok(())
    }

    fn collect_capture(&mut self) -> Result<(), End> {
        let mut capture = self.selected("capture_host");
        if !self.skips("features") {
            let question = "Set up the authenticator capture extension (reads a setup QR from a page)?";
            capture = self.ui.confirm(question, capture)?;
        }
        self.choose("capture_host", capture);
        if !capture && !self.unselected.contains("capture_host") {
            return Ok(());
        }
        // Values only: a capture host that `--yes` left out keeps its saved browser, folder and ID.
        let known = |browser: &String| CHROMIUM_BROWSERS.contains(&browser.as_str());
        let browser = self.remembered("capture_browser", Some("capture_browser")).filter(known);
        self.choose("capture_browser", browser.unwrap_or("chrome".into()));
        let folder = self.remembered("capture_dir", Some("capture_dir")).filter(|folder| !folder.is_empty());
        let folder = folder.unwrap_or_else(|| text_of(&self.data_folder("capture-extension")));
        self.choose("capture_dir", self.full_path(&folder));
        let mut id = self.remembered("capture_extension_id", Some("capture_extension_id"));
        if self.ui.interactive && id.as_deref().is_none_or(str::is_empty) {
            let question = "Capture extension ID from chrome://extensions ('later' if it is not loaded yet)";
            id = self.ui.text(question, Some("later"))?.filter(|id| id != "later");
        }
        self.choose("capture_extension_id", id);
        Ok(())
    }
}

fn path_text(value: &args::Value) -> Option<String> {
    match value {
        args::Value::Path(path) => Some(text_of(path)),
        args::Value::Text(text) => Some(text.clone()),
        _ => None,
    }
}

/// The texts of a JSON list.
pub(super) fn texts(value: Option<&Value>) -> Vec<String> {
    let items = value.and_then(Value::as_array).into_iter().flatten();
    items.filter_map(|item| item.as_str().map(str::to_owned)).collect()
}

//! The stages of setup, except for the login service.

use super::answers::FIREFOX_ID;
use super::host::{Capture, extension_version};
use super::{
    ACCESS, Applied, BROWSERS, End, Found, Platform, SERVICE_NAME, Setup, TASK_NAME, is_chromium,
    make_folder, same_folder, text_of, value_text,
};
use crate::cli::process::Limits;
use crate::cli::request::DEFAULT_UNLOCK_ORIGIN;
use crate::cli::shell;
use crate::json::{Object, Value, json};
use crate::local_https::local_origin;
use crate::native_merge;
use crate::site_url::{UrlParts, https_origin};
use std::path::{Path, PathBuf};
use std::time::Duration;

const DECRYPTING_WARNING: &str = "WARNING: a proxy that decrypts HTTPS (for example Cloudflare Tunnel) ends TLS on the \
     provider's servers. The proxy operator, and anyone who controls that proxy, can read the master password and \
     every secret you enter on the page. Do not use it for akdbx. Setup does not configure it and uses local access \
     instead.";
const NOTIFICATIONS: &str = "Unlock notifications: an agent can register a one-shot HTTPS webhook with 'akdbx \
     subscribe-unlock --webhook-url-file FILE' and end its turn; the broker posts one event when the vault is \
     unlocked (no polling). Nothing to set up here; see the skill's unlock-notifications reference.";
const EXTENSION_ID: &str = "jjoamaejjkldcjcpgncoomoaagdfimhg";
const FUNNEL_PORTS: [i64; 3] = [443, 8443, 10000];
/// The programs of each browser on Linux.
const LINUX_BROWSERS: [(&str, &[&str]); 6] = [
    ("firefox", &["firefox", "org.mozilla.firefox"]),
    ("helium", &["helium", "helium-browser"]),
    ("chrome", &["google-chrome", "google-chrome-stable"]),
    ("edge", &["microsoft-edge", "microsoft-edge-stable"]),
    ("chromium", &["chromium", "chromium-browser"]),
    ("brave", &["brave-browser", "brave-browser-stable", "brave"]),
];

/// The worse of two results.
fn worse(first: &'static str, second: &'static str) -> &'static str {
    const ORDER: [&str; 6] = ["done", "ok", "changed", "planned", "todo", "failed"];
    let place = |state: &str| ORDER.iter().position(|known| *known == state);
    if place(second) > place(first) { second } else { first }
}

/// What is at the place of a link.
enum Place {
    Missing,
    Link(PathBuf),
    Other,
}

fn link_target(path: &Path) -> Place {
    match path.symlink_metadata() {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Place::Missing,
        Ok(info) if info.is_symlink() => {}
        _ => return Place::Other,
    }
    match path.read_link() {
        Ok(target) => Place::Link(path.parent().unwrap_or(path).join(target)),
        Err(_) => Place::Other,
    }
}

/// The origin as a browser writes it: in lower case and without the default port. `None` for what is no HTTPS origin.
fn browser_origin(origin: &str) -> Option<String> {
    let origin = origin.trim_end_matches('/');
    let is_bare = UrlParts::parse(origin).is_ok_and(|parts| crate::relay::is_bare_origin(&parts));
    is_bare.then(|| https_origin(&format!("{origin}/")).ok()).flatten().map(|origin| origin.to_string())
}

impl Setup<'_> {
    // ----- 1. system

    pub(super) fn stage_system(&mut self) -> bool {
        let mut gaps = Vec::new();
        let platform = self.system.platform.name();
        let desktop = match self.system.platform {
            Platform::Windows => {
                if self.system.parts.elevated() {
                    let gap = "this shell is elevated: run setup and the broker as a normal user, without elevation";
                    gaps.push(gap.to_owned());
                }
                "Windows desktop".to_owned()
            }
            Platform::Macos => {
                if self.system.uid == 0 {
                    self.say("Run setup as the desktop user.");
                    let error = "run setup as the desktop user";
                    self.record("system", "failed", json!({"platform": platform, "error": error}));
                    return false;
                }
                "macOS login session".to_owned()
            }
            Platform::Linux => self.linux_desktop(&mut gaps),
        };
        let browsers = self.browsers();
        let find = |name| (self.system.which)(name);
        let (mkcert, tailscale) = (find("mkcert"), find("tailscale"));
        let systemctl = (self.system.platform == Platform::Linux).then(|| find("systemctl")).flatten();
        let shown = |tool: &Option<String>| tool.clone().unwrap_or_else(|| "not found".to_owned());
        let paths = format!("mkcert: {}; tailscale: {}", shown(&mkcert), shown(&tailscale));
        if browsers.is_empty() {
            let place = if self.macos() { " in /Applications or ~/Applications" } else { "" };
            let expected = BROWSERS.join(", ");
            gaps.push(format!("no supported fill extension browser found{place} (expected {expected})"));
        }
        let mut names: Vec<_> = browsers.keys().map(String::as_str).collect();
        names.sort_unstable();
        let names = if names.is_empty() { "none found".to_owned() } else { names.join(", ") };
        self.say(&format!("{platform}: {desktop}"));
        self.say(&format!("Built-in merge engine: {}", native_merge::ENGINE));
        self.say(&paths);
        self.say(&format!("Browsers: {names}"));
        for gap in &gaps {
            self.say(&format!("Gap: {gap}"));
        }
        let tools = json!({"merge_engine": native_merge::ENGINE, "mkcert": mkcert, "tailscale": tailscale,
                           "systemctl": systemctl, "browsers": browsers});
        self.tools = tools.as_object().cloned().unwrap_or_default();
        let details = json!({"python": null, "platform": platform, "desktop": desktop, "tools": tools,
                             "gaps": gaps});
        self.record("system", "ok", details);
        true
    }

    fn linux_desktop(&self, gaps: &mut Vec<String>) -> String {
        let wayland = self.variable("WAYLAND_DISPLAY").is_some()
            || self.variable("XDG_SESSION_TYPE") == Some("wayland");
        let display = self.variable("DISPLAY");
        match (wayland, display) {
            (true, display) => {
                gaps.push(
                    "native Wayland apps use native field pins; numeric window pins require an active X11 or \
                     XWayland window on the broker display"
                        .to_owned(),
                );
                let display = display.map(|display| format!(" (XWayland DISPLAY={display})"));
                format!("Wayland desktop{}", display.unwrap_or_default())
            }
            (false, Some(display)) => format!("X11 desktop (DISPLAY={display})"),
            (false, None) => {
                gaps.push(
                    "DISPLAY is not set: numeric window pins need X11 or XWayland; run setup from the desktop \
                     session that the broker will use"
                        .to_owned(),
                );
                "no desktop display in this environment".to_owned()
            }
        }
    }

    /// The browsers on this computer, with their programs.
    fn browsers(&self) -> Object {
        let mut found = Object::new();
        let mut add = |name: &str, mut paths: &mut dyn Iterator<Item = PathBuf>| {
            if let Some(path) = Iterator::find(&mut paths, |path| path.is_file()) {
                found.insert(name.to_owned(), text_of(&path).into());
            }
        };
        match self.system.platform {
            Platform::Windows => {
                let folder = |name: &str| self.variable(name).map(PathBuf::from);
                let local = folder("LOCALAPPDATA");
                let programs = [folder("ProgramFiles"), folder("ProgramFiles(x86)")];
                let all = || programs.iter().cloned().chain([local.clone()]).flatten();
                let own = || local.clone().into_iter();
                let system = || programs.iter().flatten().cloned();
                let mut look = |name: &str, bases: &mut dyn Iterator<Item = PathBuf>, path: &str| {
                    let path: PathBuf = path.split('/').collect();
                    add(name, &mut bases.map(|base| base.join(&path)).filter(|path| path.is_absolute()));
                };
                look("firefox", &mut all(), "Mozilla Firefox/firefox.exe");
                look("helium", &mut own(), "imput/Helium/Application/chrome.exe");
                look("brave", &mut all(), "BraveSoftware/Brave-Browser/Application/brave.exe");
                look("chromium", &mut all(), "Chromium/Application/chrome.exe");
                look("chrome", &mut all(), "Google/Chrome/Application/chrome.exe");
                look("edge", &mut system(), "Microsoft/Edge/Application/msedge.exe");
            }
            Platform::Macos => {
                for (name, bundle) in [
                    ("chrome", "Google Chrome"),
                    ("chromium", "Chromium"),
                    ("brave", "Brave Browser"),
                    ("edge", "Microsoft Edge"),
                    ("helium", "Helium"),
                    ("firefox", "Firefox"),
                ] {
                    let binary = if name == "firefox" { "firefox" } else { bundle };
                    let bases = [self.system.home.join("Applications"), PathBuf::from("/Applications")];
                    let program = |base: PathBuf| base.join(format!("{bundle}.app/Contents/MacOS/{binary}"));
                    add(name, &mut bases.into_iter().map(program));
                }
            }
            Platform::Linux => {
                for (name, commands) in LINUX_BROWSERS {
                    if let Some(path) = commands.iter().find_map(|command| (self.system.which)(command)) {
                        found.insert(name.to_owned(), path.into());
                    }
                }
                if !found.contains_key("firefox") {
                    const EXPORT: &str = "exports/bin/org.mozilla.firefox";
                    let paths = [
                        PathBuf::from("/snap/bin/firefox"),
                        self.system.home.join(".local/share/flatpak").join(EXPORT),
                        Path::new("/var/lib/flatpak").join(EXPORT),
                    ];
                    if let Some(path) = paths.iter().find(|path| path.is_file()) {
                        found.insert("firefox".to_owned(), text_of(path).into());
                    }
                }
            }
        }
        found
    }

    fn browser_program(&self, name: &str) -> Option<&str> {
        self.tools.get("browsers")?.get(name)?.as_str()
    }

    // ----- 2. vault

    pub(super) fn stage_vault(&mut self) -> bool {
        let Some(vault) = self.chosen("vault").map(str::to_owned) else {
            self.say(
                "No vault chosen. Setup needs the path of an existing .kdbx file; it never creates one.",
            );
            self.record("vault", "failed", json!({"error": "no vault: give --vault PATH"}));
            return false;
        };
        let keyfile = self.chosen("keyfile").map(str::to_owned);
        let problem = match self.check_vault(Path::new(&vault), keyfile.as_deref().map(Path::new)) {
            Ok(problem) => problem,
            Err(error) => {
                self.say(&format!("Vault refused: {error}"));
                self.record("vault", "failed", json!({"vault": vault, "keyfile": keyfile, "error": error}));
                return false;
            }
        };
        if !vault.to_lowercase().ends_with(".kdbx") {
            self.say("Note: the file name does not end in .kdbx.");
        }
        let shown = keyfile.as_ref().map(|keyfile| format!(" (key file {keyfile})")).unwrap_or_default();
        self.say(&format!("Vault: {vault}{shown}"));
        let saves = problem.as_ref().map_or("allowed".to_owned(), |problem| format!("refused: {problem}"));
        self.say(&format!("The broker can open this path. Saves: {saves}"));
        let mut details = json!({"vault": vault, "keyfile": keyfile, "writes": problem.is_none()});
        if let Some(problem) = problem.filter(|problem| !problem.is_empty()) {
            details["writes_problem"] = problem.into();
        }
        self.record("vault", "ok", details);
        true
    }

    /// The broker's own checks of the path, from metadata only. The text says why saves would be refused.
    fn check_vault(&self, vault: &Path, keyfile: Option<&Path>) -> Result<Option<String>, String> {
        if self.windows() {
            return self.system.parts.windows_vault(vault, keyfile);
        }
        #[cfg(unix)]
        {
            use crate::persistence::{SaveError, VaultStore};
            use crate::relay::strerror;
            use std::io::ErrorKind::NotFound;
            let store = VaultStore::new(vault).map_err(|error| match error {
                SaveError::Io(error) if error.kind() == NotFound => {
                    "the vault file does not exist; setup never creates one".to_owned()
                }
                SaveError::Io(error) => format!("the vault path cannot be resolved ({})", strerror(&error)),
                error => format!("the vault path cannot be resolved ({error})"),
            })?;
            let problem = store.check_location().map_err(|error| match error {
                SaveError::Io(error) => format!("the broker could not open this path ({})", strerror(&error)),
                error => format!("the broker would refuse this vault: {error}"),
            })?;
            if let Some(keyfile) = keyfile {
                store.check_keyfile_location(keyfile).map_err(|error| match error {
                    SaveError::Io(error) if error.kind() == NotFound => {
                        "the key file does not exist".to_owned()
                    }
                    SaveError::Io(error) => format!("the key file cannot be opened ({})", strerror(&error)),
                    error => error.to_string(),
                })?;
            }
            Ok(problem.map(|problem| problem.into_owned()))
        }
        #[cfg(not(unix))]
        Err("the vault path cannot be checked on this system".to_owned())
    }

    // ----- 3. local page

    pub(super) fn stage_page(&mut self) -> Result<bool, End> {
        if self.chosen("access") == Some("relay") {
            self.say("Skipped: the akdbx relay brings its own certificate for the page.");
            self.record("page", "skipped", json!({"reason": "the relay brings its own certificate"}));
            return Ok(true);
        }
        let (cert, key) = (self.chosen_path("tls_cert"), self.chosen_path("tls_key"));
        let host = if matches!(self.chosen("access"), Some("tailscale" | "tunnel")) {
            // Tailscale Serve verifies the broker's certificate for 127.0.0.1.
            "127.0.0.1".to_owned()
        } else {
            let origin = UrlParts::parse(&self.origin_for_access()).ok();
            origin.and_then(|origin| origin.hostname()).unwrap_or_default()
        };
        if cert.exists() || key.exists() {
            return Ok(self.check_page(&cert, &key, &host));
        }
        let files = json!({"tls_cert": text_of(&cert), "tls_key": text_of(&key)});
        self.say(&format!(
            "No certificate at {} yet. The page needs one that your browser trusts for localhost and 127.0.0.1, with \
             its unencrypted private key.",
            cert.display()
        ));
        let Some(mkcert) = self.tools.get("mkcert").and_then(Value::as_str).map(str::to_owned) else {
            self.step(
                "Install mkcert (https://github.com/FiloSottile/mkcert), or bring your own certificate and key with \
                 --tls-cert and --tls-key; then run akdbx setup again.",
                "page",
            );
            self.record("page", "todo", files);
            return Ok(false);
        };
        let ready = self.is_mkcert_ready(&mkcert);
        let issue =
            [&mkcert, "-cert-file", &text_of(&cert), "-key-file", &text_of(&key), "localhost", "127.0.0.1"]
                .map(str::to_owned);
        if !ready {
            let install = self.shell(&[mkcert, "-install".to_owned()]);
            self.step(
                &format!(
                    "Run {install} yourself. It installs a local certificate authority, which changes which \
                     certificates this computer trusts; setup never does that for you. Keep its key (rootCA-key.pem in \
                     mkcert -CAROOT) private. On Linux, Chrome and Firefox also need certutil (libnss3-tools) first. \
                     Then run akdbx setup again."
                ),
                "page",
            );
            self.say(&format!("Setup will then issue the certificate with: {}", self.shell(&issue)));
            self.record("page", "todo", files);
            return Ok(false);
        }
        let folder = cert.parent().unwrap_or(&cert).to_owned();
        let mut show = Vec::new();
        if !self.windows() {
            show.push(format!("umask 077; mkdir -p {}", shell::quote(&text_of(&folder))));
        }
        show.push(self.shell(&issue));
        let create = self.args.flag("create_cert");
        let what = format!("issue a certificate for localhost and 127.0.0.1 into {}", folder.display());
        let applied = self.change(("page", &what), &show, create, None, |setup| {
            if setup.windows() {
                setup.system.parts.private_folder(&folder)?;
            } else {
                make_folder(folder.parent().unwrap_or(&folder), true, true)?;
                make_folder(&folder, true, true)?;
            }
            let limits = Limits { umask: Some(0o077), ..Limits::seconds(60) };
            let result = setup.run(&issue, limits).map_err(|error| error.to_string())?;
            if result.status == 0 { Ok(()) } else { Err(format!("mkcert failed: {}", result.message())) }
        })?;
        if applied == Applied::Yes {
            return Ok(self.check_page(&cert, &key, &host));
        }
        if applied == Applied::No && !self.dry_run && !create {
            self.say("Add --create-cert to issue it, or give --tls-cert and --tls-key.");
        }
        self.record("page", self.outcome(applied), files);
        Ok(false)
    }

    /// Whether the user installed mkcert's certificate authority.
    fn is_mkcert_ready(&self, mkcert: &str) -> bool {
        let argv = [mkcert.to_owned(), "-CAROOT".to_owned()];
        let Ok(result) = self.run(&argv, Limits::seconds(15)) else { return false };
        let root = crate::text::strip(&result.stdout);
        result.status == 0 && !root.is_empty() && Path::new(root).join("rootCA.pem").is_file()
    }

    fn check_page(&mut self, cert: &Path, key: &Path, host: &str) -> bool {
        let files = json!({"tls_cert": text_of(cert), "tls_key": text_of(key)});
        let checked = check_tls(cert, key).and_then(|(names, not_after)| {
            if names.iter().any(|name| name == host) {
                return Ok((names, not_after));
            }
            let named = if names.is_empty() { "nothing".to_owned() } else { names.join(", ") };
            Err(format!("the certificate does not name {host} (it names {named})"))
        });
        let mut details = files;
        match checked {
            Ok((names, not_after)) => {
                let cert = cert.display();
                self.say(&format!(
                    "Certificate {cert} and key pass the broker checks; valid until {not_after}."
                ));
                details["names"] = json!(names);
                details["not_after"] = json!(not_after);
                self.record("page", "ok", details);
                true
            }
            Err(error) => {
                self.say(&format!("Certificate refused: {error}"));
                details["error"] = json!(error);
                self.record("page", "failed", details);
                false
            }
        }
    }

    // ----- 4. access

    pub(super) fn origin_for_access(&self) -> String {
        let access = self.chosen("access").unwrap_or_default();
        if let Some(origin) = self.broker.origin.as_ref().filter(|_| access != "relay") {
            return origin.clone();
        }
        let name = self.chosen("tailscale_name").filter(|name| !name.is_empty());
        match name.filter(|_| ["tailscale", "tunnel"].contains(&access)) {
            Some(name) => match self.chosen_port("tailnet_port") {
                443 => format!("https://{name}"),
                port => format!("https://{name}:{port}"),
            },
            None => DEFAULT_UNLOCK_ORIGIN.to_owned(),
        }
    }

    pub(super) fn stage_access(&mut self) -> Result<(), End> {
        let mut access = self.chosen("access").unwrap_or_default().to_owned();
        let line = ACCESS.iter().find(|(key, _)| *key == access).map_or("", |(_, line)| line);
        self.say(line);
        if access == "decrypting" {
            self.say(DECRYPTING_WARNING);
            access = "local".to_owned();
            self.choice.insert("access".into(), "local".into());
            self.note("access", "warnings", DECRYPTING_WARNING);
        }
        if access == "relay" {
            return self.access_relay();
        }
        let relay_enabled = matches!(self.system.parts.saved_relay(), Ok(Some(relay)) if relay.enabled);
        self.origin = self.origin_for_access();
        let proxied = access != "local";
        if proxied && self.chosen("tailscale_name").is_none_or(str::is_empty) && self.broker.origin.is_none()
        {
            // Say what is missing, not that loopback was refused.
            const HOW: &str = "(tailscale status --json: Self.DNSName, without the final dot)";
            self.say(&format!(
                "No tailnet name: give --tailscale-name with the full MagicDNS name, for example \
                 node.tailnet.ts.net {HOW}."
            ));
            let error = format!("no tailnet name: give --tailscale-name with the full MagicDNS name {HOW}");
            self.record("access", "failed", json!({"access": access, "error": error}));
            return Ok(());
        }
        let local_port = proxied.then(|| self.chosen_port("local_port"));
        match local_origin(&self.origin, local_port) {
            Ok(origin) => self.origin = origin.origin,
            Err(error) => {
                self.say(&format!("Origin refused: {error}"));
                self.record("access", "failed", json!({"access": access, "error": error}));
                return Ok(());
            }
        }
        if relay_enabled {
            self.step(
                "The akdbx relay is enabled. The broker that setup configures uses --unlock-origin, but other akdbx \
                 commands use the relay origin: run 'akdbx relay disable' (files are kept).",
                "access",
            );
        }
        let origin = self.origin.clone();
        if origin != DEFAULT_UNLOCK_ORIGIN {
            self.step(
                &format!(
                    "Set AKDBX_UNLOCK_ORIGIN={origin} in your private shell environment for every akdbx command (or \
                     pass --unlock-origin before the subcommand)."
                ),
                "access",
            );
        }
        if proxied {
            self.access_tailscale(&access);
        } else {
            self.say(&format!("The page opens at {origin} on this computer only."));
            self.record("access", "ok", json!({"access": access, "origin": origin}));
        }
        Ok(())
    }

    fn access_relay(&mut self) -> Result<(), End> {
        self.say(
            "Trust point: the relay operator controls the akdbx.link DNS zone and could get a second certificate for \
             your broker name; public Certificate Transparency logs would show it.",
        );
        let parts = self.system.parts;
        let ready = parts.saved_relay().and_then(|relay| match relay.filter(|relay| relay.enabled) {
            Some(relay) => Ok(parts.relay_certificate(&relay.name)?.then_some(relay.origin)),
            None => Ok(None),
        });
        match ready {
            Ok(None) => {}
            Ok(Some(origin)) => {
                self.origin = origin;
                self.say(&format!("The relay is already enabled: {}", self.origin));
                self.warn_origin_variable();
                self.record("access", "done", json!({"access": "relay", "origin": self.origin}));
                return Ok(());
            }
            Err(error) => {
                self.say(&format!("The relay folder cannot be trusted: {error}"));
                let step = "Fix the relay folder permissions, or run 'akdbx relay disable --forget'.";
                self.step(step, "access");
                self.record("access", "failed", json!({"access": "relay", "error": error}));
                return Ok(());
            }
        }
        let mut arguments = vec!["relay", "enable"];
        if let Some(url) = self.args.text("relay_url").filter(|url| !url.is_empty()) {
            arguments.extend(["--relay", url]);
        }
        let argv = self.own_command(&arguments);
        let mut origin = None;
        let what = "register this broker at the akdbx relay and save its key and certificate in the private relay folder";
        let selected = self.args.text("access") == Some("relay");
        let show = [self.shell(&argv)];
        let applied = self.change(("access", what), &show, selected, Some("access"), |setup| {
            let answer = setup.run_own(&argv, 420)?;
            origin = answer["origin"].as_str().filter(|origin| !origin.is_empty()).map(str::to_owned);
            Ok(())
        })?;
        if applied == Applied::Yes {
            self.origin = origin.unwrap_or_else(|| self.origin.clone());
            self.say(&format!("The private pages will open at {} on any device.", self.origin));
            self.warn_origin_variable();
            self.record("access", "changed", json!({"access": "relay", "origin": self.origin}));
            return Ok(());
        }
        if applied == Applied::No && !self.dry_run && !self.ui.interactive {
            self.say("Add --access relay to register this broker at the relay.");
        }
        self.record("access", self.outcome(applied), json!({"access": "relay"}));
        Ok(())
    }

    /// `serve --relay` ignores the variable, but every other command would still use it.
    pub(super) fn warn_origin_variable(&mut self) {
        let variable = self.variable("AKDBX_UNLOCK_ORIGIN").unwrap_or_default().trim_end_matches('/');
        if variable.is_empty() || variable == self.origin {
            return;
        }
        let warning = format!(
            "AKDBX_UNLOCK_ORIGIN is {variable}, not the relay origin {}: the broker uses the relay, but other akdbx \
             commands would expect that other page",
            self.origin
        );
        self.note("access", "warnings", &warning);
        self.say(&format!("Warning: {warning}."));
        self.step(
            "Unset AKDBX_UNLOCK_ORIGIN wherever you set it: every akdbx command finds the relay origin by itself.",
            "access",
        );
    }

    /// Instructions only: setup never inspects or changes Tailscale, and the broker works on loopback.
    fn access_tailscale(&mut self, access: &str) {
        let (port, local_port) = (self.chosen_port("tailnet_port"), self.chosen_port("local_port"));
        let funnel = access == "tunnel";
        if funnel && !FUNNEL_PORTS.contains(&port) {
            let error = "Tailscale Funnel accepts only ports 443, 8443 and 10000";
            self.say(error);
            self.record("access", "failed", json!({"access": access, "error": error}));
            return;
        }
        let target = format!("https://127.0.0.1:{local_port}");
        let command = |words: &[&str]| shell::command(&[&["tailscale"], words].concat(), self.windows());
        let https = format!("--https={port}");
        let verb = if funnel { "funnel" } else { "serve" };
        let start = command(&[verb, "--bg", &https, &target]);
        let off = command(&["funnel", &https, "off"]);
        let origin = &self.origin;
        self.say(&format!("The broker listens on {target} only. Setup does not check or change Tailscale."));
        const REPLACE: &str = "choose another --tailnet-port instead of replacing it (and update or remove \
             --unlock-origin or AKDBX_UNLOCK_ORIGIN if it names the old port); otherwise ";
        let (first, check) = if funnel {
            self.say(
                "Funnel publishes the page to the whole internet: only the secret link and the three-attempt block \
                 protect it. Funnel accepts only ports 443, 8443 and 10000.",
            );
            let first = format!(
                "first run tailscale funnel status; if port {port} already serves something else, {REPLACE}"
            );
            (first, format!("{off} removes it"))
        } else {
            let first = format!(
                "first run tailscale serve status: if it already shows {origin} (tailnet only) with / proxy {target} \
                 and no Funnel, nothing more is needed; if port {port} serves something else, {REPLACE}"
            );
            let check = format!(
                "then tailscale serve status must show {origin} (tailnet only) with / proxy {target}, and no Funnel"
            );
            (first, check)
        };
        let who = match self.system.platform {
            Platform::Linux => "On Linux as root or as the Tailscale operator user: ",
            _ => "",
        };
        self.step(&format!("{who}{first}run {start} yourself; {check}."), "access");
        self.step(
            match self.system.platform {
                Platform::Windows => {
                    "Make the Tailscale service trust your CA: as your user run Join-Path (mkcert -CAROOT) \
                     'rootCA.pem', then in an elevated PowerShell run certutil -addstore -f Root with that exact path. \
                     This changes the trust of the whole computer."
                }
                Platform::Macos => {
                    "Make sure Tailscale trusts the CA for the loopback HTTPS certificate on this Mac."
                }
                Platform::Linux => {
                    "Make tailscaled trust your CA: mkcert -install adds it to the system store; then run sudo \
                     systemctl restart tailscaled (this briefly drops tailnet connections)."
                }
            },
            "access",
        );
        let details = json!({"access": access, "origin": self.origin, "local_port": local_port});
        self.record("access", "todo", details);
    }

    // ----- 6. fill route

    pub(super) fn stage_fill(&mut self) -> Result<(), End> {
        let browsers = self.chosen_browsers();
        let profile = self.chosen("cdp_profile").map(str::to_owned);
        if browsers.is_empty() && profile.is_none() {
            self.say(if self.macos() {
                "Not selected. Add --browser NAME for the extension route."
            } else {
                "Not selected. Add --browser NAME (extension route, preferred) or --cdp-profile DIR."
            });
            self.record("fill", "skipped", json!({"reason": "not selected"}));
            return Ok(());
        }
        let mut state = "done";
        for browser in &browsers {
            state = worse(state, self.install_host(browser)?);
        }
        let chromium = browsers.iter().any(|browser| is_chromium(browser));
        if chromium {
            state = worse(state, self.build_extension("chrome")?);
        }
        if browsers.iter().any(|browser| browser == "firefox") {
            state = worse(state, self.build_extension("firefox")?);
        }
        if let Some(profile) = &profile {
            state = worse(state, self.create_profile(Path::new(profile))?);
        }
        let folder = |browser: &str| text_of(&self.extension_folder(browser));
        let folders: Object =
            browsers.iter().map(|browser| (browser.clone(), folder(browser).into())).collect();
        let primary = if chromium {
            self.choice.get("extension_dir").cloned()
        } else {
            folders.get("firefox").cloned()
        };
        let details = json!({"browsers": browsers, "extension_dir": primary, "extension_dirs": folders,
                             "cdp_profile": profile});
        self.record("fill", state, details);
        Ok(())
    }

    fn install_host(&mut self, browser: &str) -> Result<&'static str, End> {
        let socket = self.broker.socket_explicit.then(|| text_of(&self.broker.socket));
        let host = self.system.parts.host_state(browser, &self.system.program, socket.as_deref());
        if host.installed {
            self.say(&format!("The extension host for {browser} is already installed."));
            return Ok("done");
        }
        let mut argv = self.own_command(&["extension", "install", "--browser", browser]);
        if let Some(folder) = &host.manifest_dir {
            argv.extend(["--manifest-dir".to_owned(), text_of(folder)]);
        }
        let registry = host.files.registry.map(|registry| format!(" and {registry}")).unwrap_or_default();
        let (launcher, manifest) = (host.files.launcher.display(), host.files.manifest.display());
        let show = [self.shell(&argv), format!("writes {launcher} and {manifest}{registry}")];
        let what = format!("install the native-messaging host for {browser}");
        let key = format!("browser:{browser}");
        let applied = self
            .change(("fill", &what), &show, true, Some(&key), |setup| setup.run_own(&argv, 120).map(drop))?;
        Ok(self.outcome(applied))
    }

    pub(super) fn extension_folder(&self, browser: &str) -> PathBuf {
        self.chosen_path(if browser == "firefox" { "firefox_extension_dir" } else { "extension_dir" })
    }

    fn build_extension(&mut self, browser: &str) -> Result<&'static str, End> {
        let folder = self.extension_folder(browser);
        let shown = folder.display();
        let version = extension_version();
        let mut result = "done";
        // The build is the same for every broker: a folder that holds exactly this program's build stays. One that
        // another version built is built again; the extension keeps its saved trust.
        if self.system.parts.extension_built(browser, &folder) {
            self.say(&format!("The extension {version} is already built in {shown}."));
        } else {
            let output = text_of(&folder);
            let mut arguments = vec!["extension", "build", "--output", &output];
            if browser == "firefox" {
                arguments.extend(["--browser", "firefox"]);
            }
            let argv = self.own_command(&arguments);
            let what = format!("write the unpacked fill extension {version} to {shown}");
            let show = [self.shell(&argv)];
            let applied = self.change(("fill", &what), &show, true, Some("browsers"), |setup| {
                setup.run_own(&argv, 120).map(drop)
            })?;
            result = self.outcome(applied);
            if applied != Applied::Yes {
                return Ok(result);
            }
        }
        if browser == "firefox" {
            let parts = self.system.parts;
            let archive = folder.with_file_name(parts.extension_archive("firefox", false));
            let pack = self.own_command(&[
                "extension",
                "pack",
                "--browser",
                "firefox",
                "--output",
                &text_of(&archive),
            ]);
            self.step(
                &format!(
                    "Firefox 153 or newer: open about:debugging#/runtime/this-firefox, choose Load Temporary Add-on \
                     and select {}. The add-on ID is {FIREFOX_ID}. For Snap or Flatpak, select a ZIP of the same build \
                     instead: {} (after an akdbx update, pack and load the new ZIP). Load the add-on again after \
                     Firefox restarts. For a permanent installation, install the Mozilla-signed XPI from the GitHub \
                     release of this akdbx version ({}; docs/firefox.md): it is the same generic build.",
                    folder.join("manifest.json").display(),
                    self.shell(&pack),
                    parts.extension_archive("firefox", true)
                ),
                "fill",
            );
        } else {
            self.step(
                &format!(
                    "Load the extension once in each Chromium browser: open chrome://extensions, turn on Developer \
                     mode, choose Load unpacked and select {shown} (extension ID {EXTENSION_ID}). After an akdbx \
                     update, setup rebuilds it: click reload on the akdbx card."
                ),
                "fill",
            );
        }
        let origin = browser_origin(&self.origin).unwrap_or_else(|| self.origin.clone());
        self.step(
            &format!(
                "On first use, the akdbx toolbar popup shows the broker address that the native host names and asks you \
                 to confirm it. Confirm only {origin}, the address of this broker; then akdbx reads the broker key from \
                 that address over HTTPS. Never confirm another address."
            ),
            "fill",
        );
        self.step(
            "Pair the extension once per browser session: click the akdbx toolbar button, choose Open the pairing \
             page, check that the page shows the same code, and use the vault passkey or master password there.",
            "fill",
        );
        Ok(result)
    }

    /// The private Chromium profile with a debugging port.
    fn create_profile(&mut self, profile: &Path) -> Result<&'static str, End> {
        self.say(
            "CDP route: the broker fills a Chromium profile that runs with a debugging port. Any process of your user \
             can control that profile, and anti-bot checks often flag it (sign-in checks fail, cards are declined). \
             Prefer the extension route; keep CDP for setups without the extension and for secret reads in child \
             frames.",
        );
        let shown = text_of(profile);
        let (names, default): (&[&str], _) = if self.windows() {
            (&["chrome"], "chrome.exe")
        } else {
            (&["chrome", "chromium", "helium", "edge"], "google-chrome")
        };
        let browser = names.iter().find_map(|name| self.browser_program(name)).unwrap_or(default);
        let launch =
            [browser, &format!("--user-data-dir={shown}"), "--remote-debugging-port=0"].map(str::to_owned);
        let umask = if self.windows() { "" } else { "umask 077; " };
        self.step(
            &format!(
                "Start that browser for the broker with: {umask}{} (a non-default profile; port 0 writes \
                 DevToolsActivePort).",
                self.shell(&launch)
            ),
            "fill",
        );
        if profile.is_dir() {
            self.say(&format!(
                "The CDP profile {shown} exists; the broker checks its permissions when it starts."
            ));
            return Ok("done");
        }
        let show = if self.windows() {
            format!("create {shown} for this user and SYSTEM only")
        } else {
            format!("mkdir -m 700 {}", shell::quote(&shown))
        };
        let what = format!("create the private CDP profile folder {shown}");
        let applied = self.change(("fill", &what), &[show], true, Some("cdp_profile"), |setup| {
            if setup.windows() {
                return setup.system.parts.private_folder(profile);
            }
            make_folder(profile.parent().unwrap_or(profile), true, true)?;
            make_folder(profile, true, false)
        })?;
        Ok(self.outcome(applied))
    }

    // ----- 7. optional features

    pub(super) fn stage_features(&mut self) -> Result<(), End> {
        self.say(NOTIFICATIONS);
        self.say(
            "Optional Android device: run akdbx android setup to attach a device or create an on-demand Google Play \
             emulator on Linux.",
        );
        self.say("Merge: built into akdbx");
        let capture = self.is_chosen("capture_host");
        let state = if capture {
            self.capture()?
        } else {
            self.say("Authenticator capture host: not selected (--capture-host).");
            "ok"
        };
        let details = json!({"capture_host": capture, "merge_engine": native_merge::ENGINE});
        self.record("features", state, details);
        Ok(())
    }

    fn capture(&mut self) -> Result<&'static str, End> {
        let folder = self.chosen_path("capture_dir");
        let shown = text_of(&folder);
        let browser = self.chosen("capture_browser").unwrap_or_default().to_owned();
        let name = if self.windows() { "akdbx-browser-import.exe" } else { "akdbx-browser-import" };
        let tool = self.system.program.with_file_name(name);
        let mut state = "done";
        if folder.join("manifest.json").is_file() {
            self.say(&format!("The capture extension is already in {shown}."));
        } else {
            let argv = [text_of(&tool), "build-extension".to_owned(), shown.clone()];
            // The builder never replaces a folder. It needs the folder above, private to this user.
            let parent = folder.parent().unwrap_or(&folder).to_owned();
            let mut show = Vec::new();
            if !self.windows() {
                show.push(format!("mkdir -p -m 700 {}", shell::quote(&text_of(&parent))));
            }
            show.push(self.shell(&argv));
            let what = format!("write the unpacked capture extension to {shown}");
            let applied = self.change(("features", &what), &show, true, Some("capture_host"), |setup| {
                if setup.windows() {
                    setup.system.parts.private_folder(&parent)?;
                } else {
                    make_folder(&parent, true, true)?;
                }
                setup.checked(&argv).map(drop)
            })?;
            if applied != Applied::Yes {
                return Ok(self.outcome(applied));
            }
            state = "changed";
        }
        let id = self.chosen("capture_extension_id").filter(|id| !id.is_empty()).map(str::to_owned);
        let socket = self.capture_socket();
        let config = self.system.parts.capture_config();
        let mut registered = config.symlink_metadata().is_ok();
        if registered && self.macos() {
            let wanted = Capture {
                browser: &browser,
                tool: &tool,
                origin: &self.origin,
                socket: &socket,
                extension_id: id.as_deref(),
            };
            registered = self.system.parts.capture_matches(&wanted);
            // Without this browser's manifest, the installer uses only the same configuration and launcher again.
            if !registered && self.system.parts.capture_manifest_exists(&browser) {
                self.step(
                    "The installed QR capture registration differs or is unsafe. Review the existing configuration and \
                     browser manifest before reinstalling the capture host.",
                    "features",
                );
                return Ok("failed");
            }
        }
        if registered {
            let config = config.display();
            self.say(&format!(
                "The capture host is already registered ({config}); setup leaves it unchanged."
            ));
            return Ok(state);
        }
        let Some(id) = id else {
            self.step(
                &format!(
                    "Load {shown} unpacked in {browser} (chrome://extensions, Developer mode), copy its ID, then run \
                     akdbx setup again with --capture-host --capture-extension-id ID."
                ),
                "features",
            );
            return Ok("todo");
        };
        let mut argv = [&text_of(&tool), "install-host", "--extension-id", &id, "--origin", &self.origin]
            .map(str::to_owned)
            .to_vec();
        if self.windows() {
            argv.extend(["--browser".to_owned(), browser.clone()]);
            if self.broker.socket_explicit {
                argv.extend(["--socket".to_owned(), format!("{}-capture", self.broker.socket.display())]);
            }
        } else {
            argv.extend(["--socket", &text_of(&socket), "--browser", &browser].map(str::to_owned));
        }
        let what = format!("register the capture native host for {browser}");
        let show = [self.shell(&argv)];
        let applied = self.change(("features", &what), &show, true, Some("capture_host"), |setup| {
            setup.checked(&argv).map(drop)
        })?;
        Ok(self.outcome(applied))
    }

    /// The socket on which the broker takes captures, beside its own one.
    fn capture_socket(&self) -> PathBuf {
        let name = self.broker.socket.file_name().unwrap_or_default().to_string_lossy();
        let own = if self.macos() {
            // The system allows only short socket paths.
            if name.to_lowercase() == "u" { "s" } else { "u" }
        } else if name == "agentic-kdbx.sock" {
            "agentic-kdbx-unlock.sock"
        } else {
            "akdbx-unlock.sock"
        };
        self.broker.socket.with_file_name(own)
    }

    // ----- 8. agent skill

    /// The folder with this program's skill: the given one, a checkout's or the installed one.
    fn skill_source(&self) -> Option<PathBuf> {
        let given = self.args.path("skill_source").map(|path| self.expand(path));
        let candidates = given.map_or_else(
            || {
                let real = self.system.program.canonicalize().ok();
                let programs = [Some(self.system.program.clone()), real];
                let mut found = Vec::new();
                for program in programs.iter().flatten() {
                    // PREFIX/bin/akdbx has its data in PREFIX/share, and CHECKOUT/target/PROFILE/akdbx is a build.
                    let above = |count| program.ancestors().nth(count).map(Path::to_owned);
                    found.extend(above(3).map(|checkout| checkout.join("skills/akdbx")));
                    found.extend(above(2).map(|prefix| prefix.join("share/akdbx/skills/akdbx")));
                }
                found
            },
            |given| vec![given],
        );
        let found = candidates.into_iter().find(|folder| folder.join("SKILL.md").is_file())?;
        std::path::absolute(found).ok()
    }

    pub(super) fn stage_skill(&mut self) -> Result<(), End> {
        if !self.is_chosen("link_skill") {
            self.say("Not selected (--link-skill).");
            self.record("skill", "skipped", json!({"reason": "not selected"}));
            return Ok(());
        }
        let Some(source) = self.skill_source() else {
            self.say(
                "akdbx's skill folder was not found with this install; give --skill-source PATH (a checkout's \
                 skills/akdbx).",
            );
            self.record("skill", "failed", json!({"error": "no skill source"}));
            return Ok(());
        };
        let from = text_of(&source);
        let mut folders: Vec<PathBuf> =
            super::answers::texts(self.choice.get("skill_dirs")).into_iter().map(PathBuf::from).collect();
        if folders.is_empty() {
            let agents = [".claude", ".codex"].map(|agent| self.system.home.join(agent));
            folders =
                agents.into_iter().filter(|agent| agent.is_dir()).map(|agent| agent.join("skills")).collect();
        }
        if folders.is_empty() {
            self.say("No agent skills folder found (~/.claude or ~/.codex); give --skill-dir PATH.");
            self.record("skill", "todo", json!({"source": from}));
            return Ok(());
        }
        let (mut state, mut links) = ("done", Vec::new());
        for folder in folders {
            let target = folder.join("akdbx");
            let to = text_of(&target);
            let result = match link_target(&target) {
                Place::Missing => {
                    let kind = if self.windows() { "directory junction" } else { "symbolic link" };
                    let what = format!("link {to} to {from} ({kind})");
                    let show = [format!("{to} -> {from}")];
                    let applied =
                        self.change(("skill", &what), &show, true, Some("link_skill"), |setup| {
                            make_folder(&folder, false, true)?;
                            setup.system.parts.link(&source, &target)
                        })?;
                    self.outcome(applied)
                }
                Place::Link(current) if same_folder(&current, &source) => {
                    self.say(&format!("{to} already links to {from}."));
                    "done"
                }
                _ => {
                    self.say(&format!("{to} exists and is not a link to {from}. Setup never replaces it."));
                    self.note("skill", "errors", &format!("{to} exists and is a different link or folder"));
                    "failed"
                }
            };
            links.push(json!({"path": to, "state": result}));
            state = worse(state, result);
        }
        self.record("skill", state, json!({"source": from, "links": links}));
        Ok(())
    }

    // ----- 9. final check

    /// The broker status, after a wait for a broker that this run started.
    ///
    /// A relay broker saves a move of the relay's port before its socket listens, and its relay check can take up to
    /// the relay's time limits. Until it answers, the saved origin may still be the old one.
    fn started_broker(&mut self) -> Found {
        let mut broker = self.broker_status();
        // Up to 75 seconds.
        for _ in 0..150 {
            if !self.started_service || !broker.is_stopped() {
                break;
            }
            (self.system.sleep)(Duration::from_millis(500));
            broker = self.broker_status();
        }
        broker
    }

    /// The later stages build the extension for the origin that a started relay broker serves.
    pub(super) fn check_started_relay(&mut self) {
        if !self.started_service
            || self.chosen("access") != Some("relay")
            || !self.started_broker().is_stopped()
        {
            return;
        }
        let browsers = self.chosen_browsers();
        let mut formats = Vec::new();
        if browsers.iter().any(|browser| is_chromium(browser)) {
            formats.push("chrome");
        }
        if browsers.iter().any(|browser| browser == "firefox") {
            formats.push("firefox");
        }
        for format in formats {
            let folder = text_of(&self.extension_folder(format));
            let argv = self.own_command(&["extension", "build", "--output", &folder, "--browser", format]);
            let build = self.shell(&argv);
            self.step(
                &format!(
                    "The broker has not started yet. When it runs, build the extension again so it uses the relay \
                     origin the broker serves: {build}"
                ),
                "login",
            );
        }
    }

    pub(super) fn stage_final(&mut self, broker_ready: bool) -> Value {
        let broker = self.started_broker();
        let response = broker.response.clone().unwrap_or_default();
        let mut summary = json!({"ready": broker_ready, "running": broker.running, "origin": self.origin});
        let serve = broker_ready.then(|| self.shell(&self.serve_command(false)));
        if let Some(serve) = &serve {
            summary["serve_command"] = json!(serve);
        }
        if broker.running == json!(true) {
            let version = response.get("version");
            summary["version"] = json!(version);
            summary["locked"] = json!(response.get("locked"));
            self.say(&format!("The broker runs (version {}).", value_text(version)));
            let locked = response.get("locked").and_then(Value::as_bool);
            if response.get("unlock_blocked").and_then(Value::as_bool) == Some(true) {
                summary["unlock_blocked"] = json!(true);
                self.step(
                    "The unlock link is blocked after three failed attempts. Only if those attempts were yours and you \
                     want a new link, run: akdbx new-unlock-link --user-confirmed",
                    "final",
                );
            } else if locked == Some(true)
                && let Some(url) = response.get("unlock_url").and_then(Value::as_str)
            {
                summary["unlock_url"] = json!(url);
                self.say(
                    "It is locked. Open this private link and enter the master password there (never in chat or a \
                     terminal):",
                );
                self.ui.say(&format!("    {url}"));
            } else if locked == Some(false) {
                self.say("It is unlocked.");
            }
            for key in ["fill_routes", "default_fill_route", "extension_paired", "relay"] {
                if let Some(value) = response.get(key) {
                    summary[key] = value.clone();
                }
            }
        } else if !broker.is_stopped() {
            self.say(&format!(
                "The broker check failed ({}); a broker may run with other settings. Run akdbx status.",
                broker.error
            ));
        } else if let Some(serve) = serve {
            if !self.service_ready {
                let step =
                    format!("Start the broker in a terminal that stays open (it starts locked): {serve}");
                self.step(&step, "final");
            } else if self.macos() {
                if self.started_service {
                    let error = "the LaunchAgent loaded but the broker did not answer";
                    self.record("login", "failed", json!({"error": error}));
                }
                let step = "Log out and back in to start the saved LaunchAgent. Then check akdbx status.";
                self.step(step, "final");
            } else {
                let start = if self.windows() {
                    format!("schtasks /Run /TN {TASK_NAME}")
                } else {
                    format!("systemctl --user start {SERVICE_NAME}")
                };
                let step = format!("Start the broker now with {start}, or log in again (it starts locked).");
                self.step(&step, "final");
            }
        } else {
            self.say("The broker cannot start yet: finish the steps above.");
        }
        self.record("final", "ok", summary.clone());
        summary
    }
}

/// The broker's own load of the pair; then the names and the last day of the public certificate.
fn check_tls(cert: &Path, key: &Path) -> Result<(Vec<String>, String), String> {
    use crate::relay::{os_error_name, os_error_text};
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    use std::io::{ErrorKind, Read};
    use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};
    crate::local_https::TlsContext::load(cert, key).map_err(|error| match error.kind() {
        ErrorKind::NotFound => "the certificate or the key file does not exist".to_owned(),
        ErrorKind::PermissionDenied => os_error_text(&error),
        ErrorKind::InvalidData => {
            "the certificate and key do not load: they do not match, or the key is encrypted".to_owned()
        }
        _ => format!("the certificate or key cannot be opened ({})", os_error_name(&error)),
    })?;
    const NOT_PEM: &str = "the certificate file is not PEM";
    let mut data = Vec::new();
    let file = std::fs::File::open(cert).map_err(|_| NOT_PEM)?;
    file.take(1024 * 1024).read_to_end(&mut data).map_err(|_| NOT_PEM)?;
    let leaf = CertificateDer::from_pem_slice(&data).map_err(|_| NOT_PEM)?;
    let (_, leaf) = X509Certificate::from_der(&leaf).map_err(|_| NOT_PEM)?;
    let (mut names, mut addresses) = (Vec::new(), Vec::new());
    if let Ok(Some(extension)) = leaf.subject_alternative_name() {
        for name in &extension.value.general_names {
            match name {
                GeneralName::DNSName(name) => names.push((*name).to_owned()),
                GeneralName::IPAddress(bytes) => {
                    if let Ok(bytes) = <[u8; 4]>::try_from(*bytes) {
                        addresses.push(std::net::Ipv4Addr::from(bytes).to_string());
                    } else if let Ok(bytes) = <[u8; 16]>::try_from(*bytes) {
                        addresses.push(std::net::Ipv6Addr::from(bytes).to_string());
                    }
                }
                _ => {}
            }
        }
    }
    names.append(&mut addresses);
    let end = leaf.validity().not_after.timestamp();
    let day = chrono::DateTime::from_timestamp(end, 0).map(|time| time.format("%Y-%m-%d").to_string());
    let day = day.unwrap_or_default();
    if end as f64 <= crate::clock::wall() {
        return Err(format!("the certificate expired on {day}"));
    }
    Ok((names, day))
}

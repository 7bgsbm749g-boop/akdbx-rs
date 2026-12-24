//! The `extension` command, and the programs that browsers start as native messaging hosts.

use super::locate::{self, UnlockOrigin};
use super::output::{Step, answer, say, stop, warn};
use super::process::own_program;
use super::request::browser_origin;
use crate::args::{Arg, Matches, Parser};
use crate::browser_import::{self, Browser, ImportError};
use crate::client_trust::TrustError;
use crate::extension_host::build::{self, built_version};
use crate::extension_host::firefox::FirefoxPackage;
#[cfg(unix)]
use crate::extension_host::install::Folders;
use crate::extension_host::install::{HostFiles, InstallOptions, Installer, registration_browser};
use crate::extension_host::relay::Session;
use crate::extension_route::{
    BROWSERS, EXTENSION_ID, FIREFOX_EXTENSION_ID, HOST_NAME, HostConnection, PROTOCOL,
};
use crate::json::{self, Object, Value, json};
use crate::relay::{os_error_text, path_error};
use crate::versions::sha256_hex;
use parking_lot::Mutex;
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub fn run(args: &Matches, origin: &UnlockOrigin) -> Step<i32> {
    let action = args.word("extension_command");
    if let (Some(error), "build" | "pack") = (&origin.untrusted, action) {
        // The answer has the origin to confirm at the first pairing. That is never a guess.
        return stop(&format!("isolated setup: {error}"));
    }
    let result = match action {
        "install" => install(args),
        "refresh" => refresh(args),
        "uninstall" => uninstall(args),
        "build" | "pack" => build(args, origin),
        _ => info(),
    };
    Ok(result.map_or_else(
        |error| {
            warn(&json::spaced(&json::refused(error)));
            1
        },
        |response| answer(&response),
    ))
}

fn extension_id(browser: &str) -> &'static str {
    if browser == "firefox" { FIREFOX_EXTENSION_ID } else { EXTENSION_ID }
}

fn installer() -> Result<Installer, String> {
    let program = own_program().map_err(|error| os_error_text(&error))?;
    Installer::of_account(&program)
}

/// The folder of the program that the launchers name.
fn source(installer: &Installer) -> Value {
    installer.program().parent().unwrap_or(Path::new("/")).to_string_lossy().into()
}

fn add_files(answer: &mut Value, files: &HostFiles) {
    answer["launcher"] = files.launcher.to_string_lossy().into();
    answer["manifest"] = files.manifest.to_string_lossy().into();
    if let Some(registry) = &files.registry {
        answer["registry"] = registry.as_str().into();
    }
}

fn install(args: &Matches) -> Result<Value, String> {
    let installer = installer()?;
    let browser = args.word("browser");
    let options = InstallOptions {
        socket: args.path("socket"),
        manifest_dir: args.path("manifest_dir"),
        firefox_package: args.text("firefox_package").and_then(FirefoxPackage::parse),
    };
    let (registration, files) = installer.install(browser, &options)?;
    let mut answer = json!({"ok": true, "browser": browser, "extension_id": extension_id(browser),
                            "host": HOST_NAME, "akdbx_source": source(&installer),
                            "registration_browser": registration});
    add_files(&mut answer, &files);
    Ok(answer)
}

fn refresh(args: &Matches) -> Result<Value, String> {
    let installer = installer()?;
    let refreshed: Vec<Value> = installer
        .refresh(args.path("socket"))?
        .into_iter()
        .map(|(browser, launcher)| json!({"browser": browser, "launcher": launcher.to_string_lossy()}))
        .collect();
    Ok(json!({"ok": true, "refreshed": refreshed, "akdbx_source": source(&installer)}))
}

fn uninstall(args: &Matches) -> Result<Value, String> {
    let browser = args.word("browser");
    let removed = installer()?.uninstall(browser, args.path("manifest_dir"))?;
    Ok(json!({"ok": true, "browser": browser, "removed": removed}))
}

fn build(args: &Matches, origin: &UnlockOrigin) -> Result<Value, String> {
    let browser = args.word("browser");
    let output = args.path("output").unwrap_or(Path::new(""));
    let mut answer = json!({"ok": true, "extension_id": extension_id(browser),
                            "extension_version": built_version(),
                            "path": std::path::absolute(output).unwrap_or(output.to_owned()).to_string_lossy()});
    if args.word("extension_command") == "build" {
        build::build(output, browser).map_err(|error| path_error(&error, output))?;
    } else {
        let data = build::pack(output, browser).map_err(|error| match error.kind() {
            io::ErrorKind::AlreadyExists => {
                format!("{} exists with other contents; choose a new file", output.display())
            }
            _ => path_error(&error, output),
        })?;
        answer["size"] = data.len().into();
        answer["sha256"] = sha256_hex(&data).into();
    }
    // The build holds no address: this is the one to confirm in the popup on first use.
    answer["confirm_origin"] = browser_origin(&origin.origin).into();
    Ok(answer)
}

fn info() -> Result<Value, String> {
    let installer = installer()?;
    let mut browsers = Object::new();
    for browser in BROWSERS {
        let mut state = json!({"registration_browser": registration_browser(browser)});
        add_files(&mut state, &installer.files(browser, None));
        #[cfg(windows)]
        {
            state["registered_manifest"] = installer.registered_manifest(browser)?.into();
        }
        state["extension_id"] = extension_id(browser).into();
        state["launcher_state"] = installer.launcher_state(browser)?.name().into();
        browsers.insert(browser.to_owned(), state);
    }
    Ok(json!({"ok": true, "extension_id": EXTENSION_ID, "extension_version": built_version(),
              "host": HOST_NAME, "protocol": PROTOCOL, "akdbx_source": source(&installer),
              "browsers": browsers}))
}

// ----- the native host of the fill extension -----

/// What a launcher and the browser give to the host.
#[derive(Debug, Default, PartialEq, Eq)]
struct HostArguments {
    browser: String,
    socket: Option<PathBuf>,
    caller: String,
}

impl HostArguments {
    /// Options that are not known are ignored: Chrome on Windows adds the number of its window.
    fn parse(arguments: &[String]) -> Option<HostArguments> {
        let (mut browser, mut socket, mut others) = (None, None, Vec::new());
        let mut arguments = arguments.iter();
        while let Some(argument) = arguments.next() {
            let (name, value) =
                argument.split_once('=').map_or((&**argument, None), |(name, value)| (name, Some(value)));
            let place = match name {
                "--browser" => &mut browser,
                "--socket" => &mut socket,
                _ if argument.starts_with('-') => continue,
                _ => {
                    others.push(argument.as_str());
                    continue;
                }
            };
            *place = Some(match value {
                Some(value) => value,
                None => arguments.next()?,
            });
        }
        let browser = browser.filter(|browser| BROWSERS.contains(browser))?;
        // Firefox gives the path of the manifest, then the ID of the add-on.
        let caller = others.get(usize::from(browser == "firefox")).copied().unwrap_or_default();
        Some(HostArguments {
            browser: browser.to_owned(),
            socket: socket.filter(|socket| !socket.is_empty()).map(PathBuf::from),
            caller: caller.to_owned(),
        })
    }
}

/// Open the broker's endpoint with the same checks of the peer as every command.
fn connect(socket: Option<PathBuf>) -> Option<Box<dyn HostConnection>> {
    let socket = socket.or_else(|| locate::default_socket().ok())?;
    #[cfg(unix)]
    {
        use crate::extension_host::relay;
        // The broker of an isolated setup runs in its own account.
        let broker = crate::client_trust::native_host_broker_uid().ok()?;
        let connection = super::request::connect(&socket, broker, Some(relay::BROKER_TIMEOUT)).ok()?;
        Some(Box::new(crate::extension_route::SocketHost::new(connection).ok()?))
    }
    #[cfg(windows)]
    {
        let broker = crate::client_trust::broker_sid().ok()?;
        let connection = crate::windows::pipe::connect(socket.to_str()?, broker.as_deref()).ok()?;
        Some(Box::new(crate::extension_route::PipeHost::new(&connection).ok()?))
    }
}

/// The program that a browser starts through the installed launcher.
pub fn host_main(arguments: &[String]) -> i32 {
    let Some(arguments) = HostArguments::parse(arguments) else {
        let browsers = BROWSERS.join(",");
        warn(&format!(
            "usage: akdbx extension-host-program --browser {{{browsers}}} [--socket SOCKET] [CALLER]"
        ));
        return 2;
    };
    let session = Session {
        incoming: &mut io::stdin().lock(),
        outgoing: Arc::new(Mutex::new(io::stdout())),
        caller: &arguments.caller,
        browser: &arguments.browser,
    };
    session.run(|| connect(arguments.socket), || std::process::exit(0))
}

// ----- the native host of the private import -----

/// The program that browsers start for the private import. Its manifest names the launcher beside akdbx.
const IMPORT_PROGRAM: &str = "akdbx-browser-import";

fn import_parser() -> Parser {
    let browser = || Arg::option("--browser").choices(&BROWSERS);
    let build = Parser::new("build-extension")
        .arg(Arg::word("destination").path())
        .arg(browser().default_text("chrome"));
    let install = Parser::new("install-host")
        .arg(Arg::option("--extension-id").help("required for Chromium browsers"))
        .arg(Arg::option("--origin"));
    #[cfg(windows)]
    let commands = [
        build,
        install.arg(browser().required()).arg(
            Arg::option("--socket")
                .help("broker capture pipe; default: this user's broker pipe plus -capture"),
        ),
        Parser::new("uninstall-host").arg(browser().required()),
    ];
    #[cfg(unix)]
    let commands = [
        build,
        install
            .arg(Arg::option("--socket").path())
            .arg(browser().default_text("chrome"))
            .arg(Arg::option("--manifest-dir").path()),
    ];
    Parser::new(IMPORT_PROGRAM)
        .about(
            "The browser's native messaging host for private authenticator imports, only on the broker's computer. \
             The commands to build and to install are explicit; nothing here touches a browser, its profile or the \
             running broker.",
        )
        .commands("command", commands)
}

/// What the administrator's file of an isolated setup says about the capture endpoint.
fn trusted_endpoint() -> Result<Option<browser_import::Trusted>, TrustError> {
    Ok(locate::trusted()?.map(|trusted| browser_import::Trusted {
        #[cfg(unix)]
        broker_uid: trusted.broker_uid,
        #[cfg(windows)]
        broker_sid: trusted.broker_sid,
        origin: trusted.unlock_origin,
        capture_socket: Some(trusted.capture_socket),
    }))
}

fn import_format(browser: &str) -> Browser {
    if browser == "firefox" { Browser::Firefox } else { Browser::Chromium }
}

fn run_import_command(args: &Matches) -> Result<(), ImportError> {
    let browser = args.word("browser");
    match args.word("command") {
        "build-extension" => {
            let folder = args.path("destination").unwrap_or(Path::new(""));
            browser_import::build_extension(folder, import_format(browser))
        }
        #[cfg(windows)]
        "uninstall-host" => browser_import::uninstall_host(browser, &browser_import::Places::of_user()),
        _ => register_import_host(args, browser),
    }
}

fn register_import_host(args: &Matches, browser: &str) -> Result<(), ImportError> {
    let trusted = trusted_endpoint().map_err(|error| ImportError::Refused(error.to_string()))?;
    let given = |name: &str| args.text(name).filter(|text| !text.is_empty()).map(str::to_owned);
    let name = format!("{IMPORT_PROGRAM}{}", std::env::consts::EXE_SUFFIX);
    let executable = own_program()?.with_file_name(name);
    let (extension_id, origin) = (given("extension_id"), given("origin"));
    #[cfg(windows)]
    {
        let options = browser_import::InstallOptions { extension_id, origin, socket: given("socket") };
        let places = browser_import::Places::of_user();
        browser_import::install_host(browser, &options, &executable, &places, trusted.as_ref())
    }
    #[cfg(unix)]
    {
        let options = browser_import::InstallOptions {
            extension_id,
            origin,
            socket: args.path("socket").map(Path::to_owned),
            manifest_dir: args.path("manifest_dir").map(Path::to_owned),
        };
        let folders = Folders::of_account().map_err(ImportError::Refused)?;
        let format = import_format(browser);
        let places = browser_import::Places {
            executable: &executable,
            manifest_dir: &folders.manifests(browser),
            config: &browser_import::config_path(format),
        };
        browser_import::install_host(format, &options, &places, trusted.as_ref())
    }
}

/// The program of the private import: a native messaging host, or a command to build the extension or to register
/// the host.
pub fn import_main(arguments: &[String]) -> i32 {
    if let Some((browser, caller)) = browser_import::native_caller(arguments) {
        let result = match trusted_endpoint() {
            Ok(trusted) => browser_import::host_main(browser, &caller, trusted.as_ref()),
            // Without the administrator's file nobody knows which broker is the right one.
            Err(_) => browser_import::refuse_main(),
        };
        return i32::from(result.is_err());
    }
    let args = match import_parser().parse(arguments.iter().map(OsString::from)) {
        Ok(args) => args,
        Err(exit) => return super::end(&exit).0,
    };
    let (status, text) = browser_import::command_result(&run_import_command(&args));
    if status == 0 {
        say(&text)
    } else {
        warn(&text)
    }
    status
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    #[test]
    fn a_browser_gives_its_own_arguments_after_those_of_the_launcher() {
        let parse = |given: &[&str]| HostArguments::parse(&words(given));
        let origin = "chrome-extension://abc/";
        let expected = |browser: &str, socket: Option<&str>, caller: &str| {
            Some(HostArguments {
                browser: browser.to_owned(),
                socket: socket.map(PathBuf::from),
                caller: caller.to_owned(),
            })
        };
        let given = ["--browser", "chrome", "--socket", "/run/s", origin, "--parent-window=17"];
        assert_eq!(parse(&given), expected("chrome", Some("/run/s"), origin));
        assert_eq!(parse(&["--browser=edge", "--socket=", origin]), expected("edge", None, origin));
        // The add-on ID is the second word. Without it nobody asks.
        let manifest = "/home/jo/org.akdbx.extension.json";
        let id = "akdbx@akdbx.org";
        assert_eq!(parse(&["--browser", "firefox", manifest, id]), expected("firefox", None, id));
        assert_eq!(parse(&["--browser", "firefox", id]), expected("firefox", None, ""));
        assert_eq!(parse(&["--browser", "helium"]), expected("helium", None, ""));
        for wrong in [
            &[origin][..],
            &["--browser", "opera", origin],
            &["--browser"],
            &["--browser", "chrome", "--socket"],
        ] {
            assert_eq!(parse(wrong), None, "{wrong:?}");
        }
    }

    #[test]
    fn the_import_program_has_its_commands() {
        let parse = |given: &[&str]| import_parser().parse(given.iter().map(OsString::from));
        let args = parse(&["build-extension", "folder"]).unwrap();
        assert_eq!((args.path("destination"), args.word("browser")), (Some(Path::new("folder")), "chrome"));
        let args = parse(&["install-host", "--browser", "firefox", "--origin", "https://a.example"]).unwrap();
        assert_eq!((args.word("browser"), args.text("origin")), ("firefox", Some("https://a.example")));
        assert_eq!(parse(&["--help"]).unwrap_err().status, 0);
        for wrong in [&[][..], &["install-host", "--browser", "opera"], &["build-extension"]] {
            assert_eq!(parse(wrong).unwrap_err().status, 2, "{wrong:?}");
        }
    }
}

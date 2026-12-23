use super::*;

pub(super) fn commands() -> Vec<Parser> {
    vec![
        Parser::new("setup")
            .summary("guided setup from install to a working broker; every answer is also a flag")
            .about(
                "One guided command from install to a working broker. The broker is the only required \
                 part; every other stage is optional. At a terminal it asks questions with defaults. With \
                 --yes it never asks, and only the flags of this run select a change (start at login, \
                 relay, browsers, CDP profile, capture host, skill link); the saved answers of an earlier \
                 run give only values such as paths and ports. Setup never reads the vault, never asks \
                 for the master password, and never inspects or changes Tailscale: it prints the \
                 tailscale serve command for you to run.",
            )
            .arg(Arg::flag("-y").also("--yes").dest("yes").help(
                "never ask; make only the changes that the flags of this run select (saved answers \
                 give only paths, ports and other values)",
            ))
            .arg(Arg::flag("--dry-run").help("show every check and planned change; change nothing"))
            .arg(Arg::flag("--json").help("print a machine-readable summary on stdout"))
            .arg(
                Arg::option("--skip")
                    .repeated()
                    .choices(&["system", "vault", "page", "access", "login", "fill", "features", "skill"])
                    .metavar("STAGE")
                    .default(Value::List(vec![]))
                    .help(
                        "skip one stage: system, vault, page, access, login, fill, features, skill \
                         (repeatable)",
                    ),
            )
            .arg(
                Arg::option("--vault")
                    .path()
                    .help("existing .kdbx file; setup never creates, copies or reads it"),
            )
            .arg(Arg::option("--keyfile").path().help("existing key file of the vault, if it has one"))
            .arg(Arg::flag("--no-keyfile").help("forget a key file saved by an earlier run"))
            .arg(Arg::option("--tls-cert").path().help("existing PEM certificate for localhost or 127.0.0.1"))
            .arg(Arg::option("--tls-key").path().help("its unencrypted PEM private key (Linux: mode 0600)"))
            .arg(
                Arg::flag("--create-cert")
                    .help("issue the certificate with mkcert after you ran mkcert -install yourself"),
            )
            .arg(
                Arg::option("--access")
                    .choices(&["local", "tailscale", "relay", "tunnel", "decrypting"])
                    .help("how the private page is reached; default local"),
            )
            .arg(Arg::option("--tailscale-name").help(
                "this computer's full MagicDNS name, for example node.tailnet.ts.net (tailscale \
                 status --json: Self.DNSName, without the final dot)",
            ))
            .arg(
                Arg::option("--tailnet-port")
                    .int()
                    .help("tailnet HTTPS port (Serve default 9443; Funnel 8443)"),
            )
            .arg(
                Arg::option("--local-port")
                    .int()
                    .help("loopback port of the broker behind a proxy (default 9444)"),
            )
            .arg(Arg::option("--relay-url").help("relay control URL for akdbx relay enable"))
            .arg(
                Arg::flag("--start-at-login")
                    .undecided()
                    .help("write the login service or task and enable it"),
            )
            .arg(
                Arg::off_flag("--no-start-at-login")
                    .dest("start_at_login")
                    .help("do not set up a start at login"),
            )
            .arg(Arg::flag("--ssh-agent").undecided().help(
                "the login service also serves the vault's SSH keys to ssh and Git (akdbx serve \
                 --ssh-agent; see 'akdbx ssh')",
            ))
            .arg(
                Arg::off_flag("--no-ssh-agent")
                    .dest("ssh_agent")
                    .help("the login service serves no SSH agent"),
            )
            .arg(
                Arg::option("--browser")
                    .repeated()
                    .choices(&["helium", "chrome", "edge", "chromium", "brave", "firefox"])
                    .metavar("BROWSER")
                    .help(
                        "install the fill extension host for this browser: helium, chrome, edge, chromium, \
                         brave, firefox (repeatable)",
                    ),
            )
            .arg(Arg::flag("--no-extension").help("do not set up the extension route"))
            .arg(Arg::option("--extension-dir").path().help("folder for the unpacked fill extension"))
            .arg(
                Arg::option("--cdp-profile")
                    .path()
                    .help("private Chromium user-data folder for the CDP route (debugging port)"),
            )
            .arg(Arg::flag("--no-cdp").help("do not set up the CDP route"))
            .arg(
                Arg::flag("--capture-host")
                    .undecided()
                    .help("set up the authenticator capture extension and native host"),
            )
            .arg(Arg::off_flag("--no-capture-host").dest("capture_host"))
            .arg(
                Arg::option("--capture-browser")
                    .choices(&["helium", "chrome", "edge", "chromium", "brave"])
                    .help("browser for the capture host (default chrome)"),
            )
            .arg(
                Arg::option("--capture-extension-id").help(
                    "ID of the loaded capture extension (32 letters a-p), shown in chrome://extensions",
                ),
            )
            .arg(Arg::option("--capture-dir").path().help("folder for the unpacked capture extension"))
            .arg(Arg::flag("--link-skill").undecided().help("link the agent skills folders to akdbx's skill"))
            .arg(Arg::off_flag("--no-link-skill").dest("link_skill"))
            .arg(
                Arg::option("--skill-dir")
                    .repeated()
                    .path()
                    .help("agent skills folder to link (default: ~/.claude/skills and ~/.codex/skills)"),
            )
            .arg(Arg::option("--skill-source").path().help("the skills/akdbx folder to link to")),
    ]
}

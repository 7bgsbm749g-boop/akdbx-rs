use super::*;

pub(super) fn commands() -> Vec<Parser> {
    vec![
        Parser::new("isolate")
            .summary(
                "Linux or macOS (as root) or Windows (as an administrator): run a desktop user's broker \
                 in its own account",
            )
            .about(
                "Linux: run as root (for example sudo \"$(command -v akdbx)\" isolate). Creates the \
                 system account akdbx-USER, installs akdbx for it in /opt/akdbx/USER/venv from the \
                 release wheel (checked against the release's SHA256SUMS) or --wheel, stops the user's \
                 own broker, gives the account the vault, writes and starts the system unit \
                 akdbx-USER.service, and writes /etc/akdbx/client-UID.json so that the user's CLI and \
                 browser extension host use that broker. Run it again to update the install or the \
                 settings. Values come from the flags, then from the last run, then from the answers that \
                 akdbx setup saved for the user. macOS 13 or newer: run as root. Creates the hidden \
                 account _akdbx-USER, installs akdbx for it in /opt/akdbx/USER/venv with a Python whose \
                 files only root can change (--python), gives it a copy of the vault, stops the user's \
                 own LaunchAgent, writes and starts the LaunchDaemon org.akdbx.USER, writes \
                 /private/etc/akdbx/client-UID.json and the user's lock watch LaunchAgent \
                 (docs/macos.md). Windows: run as an administrator (elevated). Creates the local account \
                 akdbx-USER, installs akdbx for it in %ProgramFiles%\\akdbx\\akdbx-USER\\lib with a \
                 Python for all users (--python), gives the account the vault in place (access entries) \
                 or, with --vault-place move, a copy in its profile, enables its relay registration \
                 (Windows uses only relay access), stops the user's logon task, creates and starts the \
                 service akdbx-USER, and writes %ProgramFiles%\\akdbx\\trust\\client-SID.json \
                 (docs/windows.md).",
            )
            .arg(Arg::option("--user").help(
                "desktop user to serve (default: the user who ran sudo; Windows: the user at the \
                 console, else this user)",
            ))
            .arg(Arg::option("--vault").path().help("the vault (default: the one akdbx setup saved)"))
            .arg(
                Arg::option("--keyfile")
                    .path()
                    .help("key file of the vault (default: the one akdbx setup saved)"),
            )
            .arg(Arg::flag("--no-keyfile").help("the vault has no key file"))
            .arg(Arg::option("--vault-place").choices(&["keep", "move"]).help(
                "keep (default): the vault stays in your folder, and POSIX ACLs (Windows: access \
                 entries) give the broker account access, so KeePassXC and sync tools keep \
                 working; move: the broker account gets its own copy in its home (Windows: its \
                 profile), and your file is no longer used until --undo copies it back. macOS: \
                 move is the default, and keep gives the broker account macOS ACL entries",
            ))
            .arg(Arg::option("--access").choices(&["tailscale", "relay"]).help(
                "how the unlock page is reached (default: the one akdbx setup saved; local is \
                 refused); Windows: relay only, whatever akdbx setup saved",
            ))
            .arg(
                Arg::option("--tailscale-name")
                    .help("this computer's MagicDNS name, for example node.tailnet.ts.net"),
            )
            .arg(Arg::option("--tailnet-port").int().help("tailnet HTTPS port of the page (default 9443)"))
            .arg(
                Arg::option("--relay-url")
                    .help("relay control URL for the relay registration of the broker account"),
            )
            .arg(Arg::flag("--ssh-agent").undecided().help("the broker also serves its SSH agent"))
            .arg(Arg::off_flag("--no-ssh-agent").dest("ssh_agent"))
            .arg(Arg::option("--secret-sinks").path().metavar("FILE").help(
                "Windows: the sink configuration of your secret sink helper \
                 (docs/secret-sinks.md); the broker account gets a copy that only administrators \
                 can change (default: the last run's)",
            ))
            .arg(
                Arg::constant("--no-secret-sinks", Value::Flag(false))
                    .dest("secret_sinks")
                    .help("Windows: the broker has no secret sinks"),
            )
            .arg(Arg::option("--cdp-profile").path().metavar("DIR").help(
                "a private Chrome profile folder of the user for CDP pins: their akdbx CLI \
                 connects to that Chrome and passes the connection to the broker. Later runs keep \
                 it. Default: the choice of an earlier run with this option or --no-cdp-profile, \
                 else the one akdbx setup saved (macOS setup saves none), else the last run's",
            ))
            .arg(
                Arg::constant("--no-cdp-profile", Value::Flag(false))
                    .dest("cdp_profile")
                    .help("no CDP profile: pins use the browser extension route; later runs keep this"),
            )
            .arg(Arg::option("--wheel").path().help("install this akdbx wheel instead of the release wheel"))
            .arg(Arg::option("--python").path().help(
                "root-owned Python for the install (default: the last run's, else \
                 /usr/bin/python3; macOS: \
                 /Library/Frameworks/Python.framework/Versions/Current/bin/python3, whose files \
                 must all belong to root); Windows: a Python for all users that only \
                 administrators can change (default: the last run's, else the Python of this \
                 command)",
            ))
            .arg(Arg::flag("--undo").help(
                "stop the broker account's unit (macOS: its LaunchDaemon and the lock watch), put \
                 the trust file back as it was, give the vault back (its ownership and ACL \
                 entries, or the moved copy) and start the user's own broker again if it ran \
                 before; the account, its home and the install stay",
            ))
            .arg(Arg::flag("--dry-run").help("show the planned changes; change nothing"))
            .arg(Arg::flag("--json").help("print a machine-readable summary on stdout")),
    ]
}

use super::*;

pub(super) fn commands() -> Vec<Parser> {
    let android_devices = paths::config_folder().join("android-devices.json");
    let ssh_agent =
        std::env::var("AKDBX_SSH_AGENT").is_ok_and(|value| ["1", "true", "yes"].contains(&value.as_str()));
    vec![
        Parser::new("serve")
            .summary("unlock a KDBX and run the local broker")
            .arg(
                Arg::option("--lock-timeout")
                    .of("timeout_seconds", types::timeout_seconds)
                    .metavar("SECONDS")
                    .default_text("3600")
                    .env("AKDBX_LOCK_TIMEOUT")
                    .help("lock after this many seconds of vault inactivity (default 3600)"),
            )
            .arg(Arg::word("database").path())
            .arg(Arg::option("--card-browser-profile").path().env("AKDBX_CARD_BROWSER_PROFILE").help(
                "existing private Chrome user-data directory with local CDP enabled; no browser is \
                 launched",
            ))
            .arg(Arg::option("--keyfile").path())
            .arg(
                Arg::option("--password-browser-profile").path().env("AKDBX_PASSWORD_BROWSER_PROFILE").help(
                    "operator-selected private Chrome user data directory with remote debugging enabled",
                ),
            )
            .arg(Arg::option("--browser-profile-root").path().set_env("AKDBX_BROWSER_PROFILE_ROOT").help(
                "private folder of agent desktop slots (env AKDBX_BROWSER_PROFILE_ROOT): each slot \
                 ROOT/slotN is one Chrome user-data directory with local CDP enabled. Password, \
                 card and identity pins then name their slot (--browser-slot); replaces \
                 --password-browser-profile and --card-browser-profile",
            ))
            .arg(
                Arg::flag("--yes-on-fill")
                    .help("deprecated no-op: fills no longer require terminal approval"),
            )
            .arg(Arg::flag("--web-unlock").help("compatibility flag: private web unlock is always enabled"))
            .arg(Arg::option("--unlock-socket").path().hidden())
            .arg(Arg::option("--unlock-url").hidden())
            .arg(Arg::option("--notification-state").path().help(
                "private durable until-unlock subscription file; default beside broker socket. \
                 Linux saves a blocked unlock link beside this file when it is given, otherwise in \
                 ${XDG_STATE_HOME:-~/.local/state}/akdbx",
            ))
            .arg(Arg::option("--secret-sinks").path().env("AKDBX_SECRET_SINKS").help(
                "operator sink configuration for deliver-secret (trusted ownership and \
                 permissions; private DACL on Windows)",
            ))
            .arg(Arg::option("--sms-sources").path().help(
                "private file of SMS verification sources (names, kinds and webhook token hashes); \
                 default beside --notification-state, or in the per-user state folder",
            ))
            .arg(
                Arg::option("--tls-cert")
                    .path()
                    .help("trusted PEM certificate for the loopback HTTPS private page"),
            )
            .arg(
                Arg::option("--tls-key")
                    .path()
                    .help("private PEM certificate key (Linux: mode 0600; Windows: restrictive DACL)"),
            )
            .arg(
                Arg::option("--local-port")
                    .int()
                    .help("loopback HTTPS port when --unlock-origin is a remote (Tailscale Serve) origin"),
            )
            .arg(Arg::flag("--relay").help(
                "require the saved akdbx relay (akdbx relay enable) and its origin; \
                 AKDBX_UNLOCK_ORIGIN is then ignored. Without this flag, serve uses an enabled \
                 relay unless --unlock-origin or AKDBX_UNLOCK_ORIGIN is set",
            ))
            .arg(Arg::flag("--no-print-unlock-link").help(
                "do not print the private unlock link at start; print only that the vault is \
                 locked and to run 'akdbx status'. Recommended for a service or task, whose output \
                 a log such as the systemd journal keeps",
            ))
            .arg(
                Arg::option("--default-fill-route")
                    .choices(&["cdp", "extension"])
                    .default_text(if cfg!(target_os = "macos") { "extension" } else { "cdp" })
                    .env("AKDBX_DEFAULT_FILL_ROUTE")
                    .help(
                        "route for pins that name none: cdp (debugging port) or extension (paired browser \
                         extension)",
                    ),
            )
            .arg(
                Arg::option("--android-devices")
                    .path()
                    .default(Value::Path(android_devices.clone()))
                    .set_env("AKDBX_ANDROID_DEVICES")
                    .help(format!(
                        "operator file naming Android devices for the android commands (env \
                         AKDBX_ANDROID_DEVICES; default {}); read at \
                         each request, so a change needs no restart",
                        android_devices.display()
                    )),
            )
            .arg(Arg::option("--client-uid").int().set_env("AKDBX_CLIENT_UID").help(
                "Linux and macOS, isolated setup: this broker runs in its own account and serves \
                 the desktop user with this UID (env AKDBX_CLIENT_UID). Its socket folder gets \
                 mode 0711 and its sockets accept only that user and the broker account",
            ))
            .arg(Arg::option("--client-sid").set_env("AKDBX_CLIENT_SID").help(
                "Windows, isolated setup: this broker runs in its own account and serves the \
                 desktop user with this SID (env AKDBX_CLIENT_SID). Its pipes let only that user, \
                 the broker account and SYSTEM connect, and that user cannot add an instance of \
                 them, except of the SSH agent pipe (Windows OpenSSH opens it with write access)",
            ))
            .arg(Arg::flag("--ssh-agent").default(Value::Flag(ssh_agent)).help(
                "also serve an ssh-agent endpoint that signs with the vault's SSH keys (KeeAgent \
                 format; env AKDBX_SSH_AGENT=1). The keys stay in the broker; ssh and Git use it \
                 through SSH_AUTH_SOCK ('akdbx ssh env', 'akdbx ssh git-setup')",
            ))
            .arg(Arg::option("--ssh-agent-socket").path().set_env("AKDBX_SSH_AGENT_SOCKET").help(
                "agent endpoint (default beside the broker socket; Windows: the broker pipe name \
                 plus -ssh)",
            )),
        Parser::new("search")
            .summary("return matching non-secret login metadata")
            .arg(Arg::word("query").optional().default_text("")),
        Parser::new("fill")
            .summary("autofill using a handle returned by search")
            .arg(Arg::word("handle"))
            .arg(Arg::option("--mode").choices(&["login", "username", "password"]).default_text("login"))
            .arg(
                Arg::option("--target")
                    .required()
                    .help("fresh single-use pin-target token; no global fallback"),
            ),
        Parser::new("pin-target")
            .summary(
                "pin an independently verified local foreground PID/window and current input-focus \
                 window for 30 seconds",
            )
            .arg(Arg::option("--pid").int().required())
            .arg(
                Arg::option("--window")
                    .of("<lambda>", any_int)
                    .required()
                    .help("verified X11 client window ID or Windows top-level HWND, decimal or 0x hex"),
            )
            .arg(Arg::option("--browser-slot").metavar("SLOT").help(
                "agent desktop slot whose Chrome owns the window (Linux, broker 0.35.3+): the \
                 broker pins it on that slot's X display; --pid must be that Chrome. Not taken \
                 from $AGENT_DESKTOP_SLOT",
            )),
        Parser::new("pin-password-target")
            .summary(
                "pin an exact HTTPS main-frame or same-site child-frame password field; no keyboard \
                 fallback",
            )
            .arg(Arg::option("--page-id").required())
            .arg(Arg::option("--frame-id").required())
            .arg(Arg::option("--selector").required())
            .one_of(
                true,
                [
                    Arg::option("--top-url")
                        .help("exact observed top-level page URL, query and fragment included"),
                    Arg::option("--top-url-file").path().metavar("PATH").help(
                        "owned private file (mode 0600, at most 4096 bytes) that holds the --top-url \
                         value; use it when the URL contains a token. The URL is never printed",
                    ),
                ],
            )
            .arg(Arg::option("--frame-origin").help(
                "exact HTTPS origin of the child frame named by --frame-id (from \
                 list-password-frames); the saved credential must match this origin; requires \
                 broker password_frame_protocol 1",
            ))
            .arg(
                Arg::option("--mode")
                    .choices(&["password", "username", "login", "totp", "read"])
                    .default_text("password")
                    .help(
                        "read pins a focused element that shows a secret, for capture-secret or \
                         capture-totp; never select its text",
                    ),
            )
            .arg(Arg::flag("--qr").help(
                "with --mode read: pin a focused <img>, <canvas> or inline <svg> \
                 that shows a setup QR code; the browser decodes it, for \
                 capture-totp --qr only (broker totp_qr_capture_protocol 1)",
            ))
            .arg(Arg::option("--username-selector").help("required in login mode; no Tab traversal"))
            .arg(Arg::option("--password-purpose").choices(&["current-password", "new-password"]).help(
                "explicitly verified purpose for password-only fields with absent or on \
                 autocomplete",
            ))
            .arg(Arg::flag("--allow-autocomplete-off").help(
                "allow a verified off password field; requires --password-purpose and broker \
                 capability",
            ))
            .arg(Arg::option("--route").choices(&["cdp", "extension"]).help(
                "cdp (debugging port) or extension (paired browser extension); default: the \
                 broker's",
            ))
            .arg(Arg::flag("--explain").help(
                "run every check before the secret, arm nothing, and list each failed check by its \
                 reason code (broker pin_explain_protocol 1)",
            ))
            .arg(Arg::option("--browser-slot").metavar("SLOT").help(
                "agent desktop slot whose Chrome holds the page (cdp route), for example slot2; \
                 default: $AGENT_DESKTOP_SLOT. Required when the broker runs with \
                 --browser-profile-root",
            )),
        Parser::new("capture-page-shape")
            .summary(
                "read-only: record the structure of one field (allowlisted attributes, guard styles, \
                 geometry, hit test, never values) and every reason a pin of --kind would refuse, for a \
                 test fixture; prints origins, never a full URL (CDP route; 0.67.0)",
            )
            .arg(Arg::option("--page-id").required())
            .arg(Arg::option("--frame-id").required())
            .one_of(
                true,
                [
                    Arg::option("--top-url").help("exact verified top-level page URL"),
                    Arg::option("--top-url-file").path().metavar("PATH").help(
                        "owned private file (mode 0600, at most 4096 bytes) that holds the --top-url \
                         value; use it when the URL contains a token. The URL is never printed",
                    ),
                ],
            )
            .arg(Arg::flag("--address-processor").help(
                "allow this identity field in the exact checkout frame of a listed or approved \
                 processor",
            ))
            .one_of(
                true,
                [
                    Arg::option("--frame-url").help("exact URL of the frame that holds the field"),
                    Arg::option("--frame-url-file").path().metavar("PATH").help(
                        "owned private file (mode 0600, at most 262144 bytes) that holds the \
                         --frame-url value; use it when the URL contains a token. The URL is never \
                         printed",
                    ),
                ],
            )
            .arg(Arg::option("--selector").required())
            .arg(
                Arg::option("--kind")
                    .choices(&["username", "password", "card", "identity", "code"])
                    .required(),
            )
            .arg(
                Arg::option("--field")
                    .required()
                    .help("the detail the pin asks for, e.g. cc-number or current-password"),
            )
            .arg(Arg::option("--field-purpose").help("as the pin would name it; must equal --field"))
            .arg(
                Arg::flag("--allow-autocomplete-off")
                    .help("as the pin would allow it; needs --field-purpose"),
            )
            .arg(Arg::option("--phone-digit").int().metavar("N").help(
                "with --kind identity --field tel and --of-last: one box of a split phone-digit \
                 challenge, as pin-identity-target takes it",
            ))
            .arg(
                Arg::option("--of-last")
                    .int()
                    .metavar("M")
                    .help("with --phone-digit, as pin-identity-target takes it"),
            )
            .arg(Arg::option("--browser-slot").metavar("SLOT").help(
                "agent desktop slot whose Chrome holds the page (cdp route), for example slot2; \
                 default: $AGENT_DESKTOP_SLOT. Required when the broker runs with \
                 --browser-profile-root",
            )),
        Parser::new("list-password-frames")
            .summary("read-only: list frame ids, origins and visible field counts of one exact HTTPS page")
            .one_of(
                true,
                [
                    Arg::option("--top-url").help("exact verified top-level page URL"),
                    Arg::option("--top-url-file").path().metavar("PATH").help(
                        "owned private file (mode 0600, at most 4096 bytes) that holds the --top-url \
                         value; use it when the URL contains a token. The URL is never printed",
                    ),
                ],
            )
            .arg(
                Arg::option("--page-id")
                    .help("page target id; required only when several tabs show the same exact URL"),
            )
            .arg(
                Arg::option("--route")
                    .choices(&["cdp", "extension"])
                    .help("cdp or extension; default: the broker's"),
            )
            .arg(Arg::option("--browser-slot").metavar("SLOT").help(
                "agent desktop slot whose Chrome holds the page (cdp route), for example slot2; \
                 default: $AGENT_DESKTOP_SLOT. Required when the broker runs with \
                 --browser-profile-root",
            )),
        Parser::new("create-entry")
            .summary("prepare a private new-entry form with either all destination fields or none")
            .about("prepare a private new-entry form with either all destination fields or none")
            .arg(Arg::option("--title").help("exact selected/destination metadata"))
            .arg(Arg::option("--username").help("exact selected/destination metadata"))
            .arg(Arg::option("--url").help("exact selected/destination metadata"))
            .arg(Arg::option("--group").help("exact selected/destination metadata"))
            .arg(Arg::option("--valid-minutes").of("minutes", types::minutes).metavar("N").help(
                "keep the private page valid for N minutes (1 to 30); default: 5 (15 for the blank \
                 new-entry page). The page stays single use",
            )),
        Parser::new("generate-entry")
            .summary("stage a broker-generated password for a new entry")
            .about("stage a broker-generated password for a new entry")
            .arg(Arg::option("--title").required().help("exact selected/destination metadata"))
            .arg(Arg::option("--username").required().help("exact selected/destination metadata"))
            .arg(Arg::option("--url").required().help("exact selected/destination metadata"))
            .arg(Arg::option("--group").required().help("exact selected/destination metadata"))
            .arg(Arg::option("--length").int().default(Value::Int(24)))
            .arg(
                Arg::option("--symbols")
                    .default_text("!@#$%*-_+=?")
                    .help("allowed ASCII punctuation; empty for letters and digits"),
            )
            .arg(Arg::flag("--single-field").help(
                "the verified form has one new-password field and no confirmation field: return \
                 only a password fill reference; commit after that one fill",
            )),
        Parser::new("create-sso-entry")
            .summary("save a Google, GitHub or Apple SSO identity (no password form)")
            .about("save a Google, GitHub or Apple SSO identity (no password form)")
            .arg(Arg::option("--title").required().help("exact selected/destination metadata"))
            .arg(Arg::option("--username").required().help("exact selected/destination metadata"))
            .arg(Arg::option("--url").required().help("exact selected/destination metadata"))
            .arg(Arg::option("--group").required().help("exact selected/destination metadata"))
            .arg(Arg::option("--auth-method").choices(&["google", "github", "apple"]).required().help(
                "verified SSO provider (apple: Sign in with Apple; broker 0.61.9+); no separate \
                 site password",
            )),
        Parser::new("create-passwordless-entry")
            .summary("save an email-code or passkey-only identity (no password or saved code)")
            .about("save an email-code or passkey-only identity (no password or saved code)")
            .arg(Arg::option("--title").required().help("exact selected/destination metadata"))
            .arg(Arg::option("--username").required().help("exact selected/destination metadata"))
            .arg(Arg::option("--url").required().help("exact selected/destination metadata"))
            .arg(Arg::option("--group").required().help("exact selected/destination metadata"))
            .arg(Arg::option("--auth-method").choices(&["email_code", "passkey"]).required().help(
                "email_code: verified native email-code sign-in, never save the code; passkey: the \
                 site signs in only with a passkey (broker 0.96.0+), then register it with \
                 pin-passkey --mode create; no separate site password",
            )),
        Parser::new("update-password")
            .summary("prepare a private password save")
            .about("prepare a private password save")
            .arg(Arg::word("handle"))
            .arg(Arg::option("--title").required().help("exact selected/destination metadata"))
            .arg(Arg::option("--username").required().help("exact selected/destination metadata"))
            .arg(Arg::option("--url").required().help("exact selected/destination metadata"))
            .arg(Arg::option("--group").required().help("exact selected/destination metadata"))
            .arg(Arg::option("--valid-minutes").of("minutes", types::minutes).metavar("N").help(
                "keep the private page valid for N minutes (1 to 30); default: 5 (15 for the blank \
                 new-entry page). The page stays single use",
            )),
        Parser::new("generate-password")
            .summary("stage a broker-generated password for an existing entry")
            .about("stage a broker-generated password for an existing entry")
            .arg(Arg::word("handle"))
            .arg(Arg::option("--title").required().help("exact selected/destination metadata"))
            .arg(Arg::option("--username").required().help("exact selected/destination metadata"))
            .arg(Arg::option("--url").required().help("exact selected/destination metadata"))
            .arg(Arg::option("--group").required().help("exact selected/destination metadata"))
            .arg(Arg::option("--length").int().default(Value::Int(24)))
            .arg(
                Arg::option("--symbols")
                    .default_text("!@#$%*-_+=?")
                    .help("allowed ASCII punctuation; empty for letters and digits"),
            )
            .arg(Arg::flag("--single-field").help(
                "the verified form has one new-password field and no confirmation field: return \
                 only a password fill reference; commit after that one fill",
            )),
        Parser::new("setup-totp")
            .summary(
                "import an authenticator key through a private page for an existing entry; never pass \
                 keys on the command line",
            )
            .about(
                "import an authenticator key through a private page for an existing entry; never pass \
                 keys on the command line",
            )
            .arg(Arg::word("handle"))
            .arg(Arg::option("--title").required().help("exact selected/destination metadata"))
            .arg(Arg::option("--username").required().help("exact selected/destination metadata"))
            .arg(Arg::option("--url").required().help("exact selected/destination metadata"))
            .arg(Arg::option("--group").required().help("exact selected/destination metadata"))
            .arg(
                Arg::flag("--replace")
                    .help("explicitly permit replacing this entry's existing authenticator"),
            ),
        Parser::new("add-url")
            .summary(
                "metadata-only: let a selected entry fill on one more exact HTTPS origin (KeePassXC \
                 Additional URL); the origin must be on the same site (registrable domain) as the saved \
                 URL",
            )
            .about(
                "metadata-only: let a selected entry fill on one more exact HTTPS origin (KeePassXC \
                 Additional URL); the origin must be on the same site (registrable domain) as the saved \
                 URL",
            )
            .arg(
                Arg::option("--url")
                    .required()
                    .help("exact HTTPS origin, for example https://login.example.com/"),
            )
            .arg(Arg::flag("--cross-site").help(
                "the origin is on another site: stage it and return a private approval page; only \
                 the user's approval there, with the vault passkey or master password, saves it \
                 (broker 0.62.0+)",
            ))
            .arg(Arg::option("--valid-minutes").of("minutes", types::minutes).metavar("N").help(
                "keep the private page valid for N minutes (1 to 30); default: 5 (15 for the blank \
                 new-entry page). The page stays single use",
            ))
            .arg(Arg::word("handle").help("fresh selected-entry handle from search")),
        Parser::new("remove-url")
            .summary("metadata-only: remove one additional exact HTTPS origin from a selected entry")
            .about("metadata-only: remove one additional exact HTTPS origin from a selected entry")
            .arg(
                Arg::option("--url")
                    .required()
                    .help("exact HTTPS origin, for example https://login.example.com/"),
            )
            .arg(Arg::word("handle").help("fresh selected-entry handle from search")),
        Parser::new("move-entry")
            .summary("metadata-only: move a selected entry into another existing group")
            .about("metadata-only: move a selected entry into another existing group")
            .arg(
                Arg::option("--to-group")
                    .required()
                    .help("exact existing destination group path; '' is the top level"),
            )
            .arg(Arg::word("handle").help("fresh selected-entry handle from search")),
        Parser::new("delete-entry")
            .summary(
                "metadata-only: move a selected entry into the vault's existing recycle bin (never a \
                 permanent delete)",
            )
            .about(
                "metadata-only: move a selected entry into the vault's existing recycle bin (never a \
                 permanent delete)",
            )
            .arg(Arg::word("handle").help("fresh selected-entry handle from search")),
        Parser::new("edit-entry")
            .summary(
                "metadata-only: change a selected login entry's title, username or main URL (a new URL \
                 must be HTTPS on the same site), or an SSO entry's provider; never the password",
            )
            .about(
                "metadata-only: change a selected login entry's title, username or main URL (a new URL \
                 must be HTTPS on the same site), or an SSO entry's provider; never the password",
            )
            .arg(Arg::option("--title").help("new title (at most 256 bytes)"))
            .arg(Arg::option("--username").help("new username"))
            .arg(
                Arg::option("--url")
                    .help("new main URL: HTTPS on the same site (registrable domain) as the saved URL"),
            )
            .arg(
                Arg::option("--auth-method")
                    .choices(&["google", "github", "apple"])
                    .help("new SSO provider of an entry that create-sso-entry saved (broker 0.61.9+)"),
            )
            .arg(Arg::word("handle").help("fresh selected-entry handle from search")),
        Parser::new("create-group")
            .summary("create one empty group under an existing group")
            .about("create one empty group under an existing group")
            .arg(Arg::option("--name").required().help("new group name (no /, at most 256 bytes)"))
            .arg(
                Arg::option("--parent")
                    .default_text("")
                    .help("exact existing parent group path; '' (default) is the top level"),
            ),
        Parser::new("write-status").summary("check/cancel a staged write").arg(Arg::word("write_handle")),
        Parser::new("cancel-write").summary("check/cancel a staged write").arg(Arg::word("write_handle")),
        Parser::new("commit-password")
            .summary("save staged password after verified website acceptance")
            .arg(Arg::word("write_handle"))
            .arg(Arg::flag("--site-accepted").required()),
        Parser::new("fill-generated")
            .summary("fill a single-use generated password reference into a verified focused field")
            .arg(Arg::word("handle"))
            .arg(Arg::option("--target-url").required().help("independently verified reset site URL"))
            .arg(
                Arg::option("--target")
                    .required()
                    .help("fresh single-use pin-target token; no global fallback"),
            ),
        Parser::new("fill-totp")
            .summary("generate and directly fill a saved TOTP code; returns no key or code")
            .arg(Arg::word("handle").help("fresh selected-entry handle from search"))
            .arg(
                Arg::option("--target-url")
                    .required()
                    .help("independently verified HTTPS challenge URL; must match the entry origin"),
            )
            .arg(Arg::flag("--pending").help(
                "fill a code of the pending authenticator that capture-totp saved, to confirm a \
                 website enrollment",
            ))
            .arg(
                Arg::option("--target")
                    .required()
                    .help("fresh single-use pin-target token; no global fallback"),
            ),
        Parser::new("lock").summary("lock the vault and keep the broker running"),
        Parser::new("lock-watch").summary(
            "macOS, isolated setup: run in your login session; the broker in its own account locks \
             when this session locks its screen or sleeps",
        ),
        Parser::new("status").summary("check broker status"),
        Parser::new("new-unlock-link")
            .summary(
                "replace a blocked unlock link; only after the user confirms the failed attempts were \
                 theirs",
            )
            .about(
                "Works only while the current unlock link is blocked after three failed attempts. The \
                 broker cannot verify the user: ask the user first whether they made the failed attempts \
                 and want a new link. Never retry automatically.",
            )
            .arg(Arg::flag("--user-confirmed").required().help("the user said yes to both questions")),
        Parser::new("subscribe-unlock")
            .summary("register a one-shot HTTPS unlock webhook; no active agent wait")
            .arg(
                Arg::option("--webhook-url-file")
                    .path()
                    .required()
                    .help("owned mode-0600 file containing the private callback URL"),
            )
            .arg(Arg::option("--ttl").int().default(Value::Int(0)).help(
                "0 waits until unlock/cancel (default); 60–3600 seconds only for an explicitly \
                 time-limited wait",
            ))
            .arg(Arg::flag("--blocked-events").help(
                "also send akdbx.unlock-blocked when the unlock link is blocked (broker 0.25.0+); \
                 only for a consumer that rechecks status on every event",
            )),
        Parser::new("unlock-subscription-status")
            .summary("inspect/cancel a one-shot unlock subscription")
            .arg(Arg::word("subscription_id")),
        Parser::new("unsubscribe-unlock")
            .summary("inspect/cancel a one-shot unlock subscription")
            .arg(Arg::word("subscription_id")),
        Parser::new("merge")
            .summary("merge another encrypted KDBX into the broker vault using held credentials")
            .arg(
                Arg::word("source")
                    .path()
                    .help("source KDBX (unchanged); same password and key file as target"),
            )
            .arg(Arg::flag("--check").help("verify a staged encrypted merge without replacing the target"))
            .arg(Arg::flag("--refresh-target").help(
                "reconcile the verified broker state, current disk target and source using held \
                 credentials",
            ))
            .arg(Arg::flag("--preserve-conflicts").help(
                "keep every logical version in encrypted in-vault capsules; current target wins \
                 active timestamp ties",
            ))
            .arg(
                Arg::option("--operation-id")
                    .help("32 lowercase hex characters; reuse only to retrieve the same durable receipt"),
            ),
        Parser::new("admit")
            .summary(
                "opt-in exact-byte conditional admission with external encrypted snapshots; policy \
                 review required",
            )
            .about(
                "Exact-byte snapshot-admission-v1; explicit group verification profiles require CLI and \
                 broker 0.8.0 or newer. Policy review required.",
            )
            .arg(Arg::word("source").path())
            .arg(Arg::option("--policy").choices(&["snapshot-admission-v1"]).required())
            .arg(
                Arg::option("--group-verification")
                    .choices(&["group-semantic-v1", "group-tag-sequence-v1", "native-group-selection-v1"])
                    .default_text("group-semantic-v1")
                    .help("explicit group contract; extended profiles require broker group protocol 2"),
            )
            .arg(Arg::option("--snapshot-dir").path().required().help(
                "existing mode-0700 directory outside the synced vault; permanently bound for \
                 recovery",
            ))
            .arg(
                Arg::option("--if-match")
                    .help("optional current encrypted target SHA256; no quotes or wildcard"),
            )
            .arg(Arg::flag("--check").help("read-only admission check; retain snapshots and receipt"))
            .arg(
                Arg::option("--operation-id")
                    .help("32 lowercase hex; use merge-status to recover this same operation"),
            ),
        Parser::new("merge-status")
            .summary("read a durable merge receipt, including after restart")
            .arg(Arg::word("operation_id")),
    ]
}

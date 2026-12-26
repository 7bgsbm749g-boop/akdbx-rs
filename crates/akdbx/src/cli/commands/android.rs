use super::*;

pub(super) fn commands() -> Vec<Parser> {
    vec![
        Parser::new("android")
            .summary("Android devices: inspect the focused app, pin a verified field, fill it (no secret \
                      output)")
            .about("Pin fields for verified fills and Chrome reads in the focused app on an Android device \
                    that the operator configured for the broker. The value goes from the broker to an akdbx \
                    helper on the device over adb standard input; it is never an argument, typed key, \
                    clipboard content or output.")
            .commands(
                "android_command",
                [
                    Parser::new("setup")
                        .summary("connect an existing device (Linux, macOS) or provision an on-demand Google \
                                  Play emulator (Linux)")
                        .one_of(
                            false,
                            [
                                Arg::option("--attach")
                                    .metavar("ADB_SERIAL")
                                    .help("connect a device you manage; never start or stop it"),
                                Arg::flag("--create")
                                    .help("create a private persistent stock Google Play AVD (Linux)"),
                                Arg::option("--manage-avd")
                                    .metavar("AVD")
                                    .help("explicitly manage an existing, stopped AVD (Linux)"),
                            ],
                        )
                        .arg(
                            Arg::option("--device")
                                .default_text("android")
                                .help("device name in the broker configuration"),
                        )
                        .arg(Arg::option("--adb").path().help("adb executable for --attach"))
                        .arg(
                            Arg::option("--adb-port")
                                .int()
                                .help("adb server port for attached devices (5037) or reserved emulator \
                                       notification port (5043)"),
                        )
                        .arg(
                            Arg::option("--emulator-port")
                                .int()
                                .default(Value::Int(5584))
                                .help("private even console port (managed)"),
                        )
                        .arg(
                            Arg::option("--sdk")
                                .path()
                                .help("Android SDK root (default: ANDROID_HOME, then ~/Android/Sdk; \
                                       ~/Library/Android/sdk on macOS)"),
                        )
                        .arg(
                            Arg::option("--avd-home")
                                .path()
                                .help("AVD registry containing NAME.ini, or directory for a new AVD"),
                        )
                        .arg(
                            Arg::option("--idle-seconds")
                                .int()
                                .default(Value::Int(180))
                                .help("stop after last operation (120–3600 seconds)"),
                        ),
                    Parser::new("wake")
                        .summary("boot a managed emulator before requesting a mobile approval")
                        .arg(Arg::option("--device").required()),
                    Parser::new("run")
                        .summary("keep the device awake for a command; release when the command finishes")
                        .arg(Arg::option("--device").required())
                        .arg(Arg::word("argv").rest().help("-- PROGRAM ARGS (no shell)")),
                    Parser::new("pair")
                        .summary("approve an Android credential provider on a private page")
                        .about("By default, request all permissions: use and create passkeys, receive \
                                passwords and authenticator codes. Review them on the private approval page.")
                        .arg(
                            Arg::word("code")
                                .help("public device code displayed by the Android app, such as ABCD-EFGH"),
                        )
                        .arg(Arg::switch("--register").help("allow new passkeys (requires a writable vault)"))
                        .arg(Arg::switch("--passwords").help("allow passwords and authenticator codes"))
                        .arg(
                            Arg::option("--site")
                                .repeated()
                                .metavar("SITE")
                                .default(Value::List(vec![]))
                                .help("allow only this site and its subdomains (an HTTPS origin or a host \
                                       name; repeatable)"),
                        )
                        .arg(
                            Arg::option("--group")
                                .repeated()
                                .metavar("PATH")
                                .default(Value::List(vec![]))
                                .help("allow only entries in this vault group and its subgroups, e.g. \
                                       Internet/Shopping (repeatable)"),
                        ),
                    Parser::new("remote-pair")
                        .summary("pair AKDBX Remote, which shows a phone to the agent; no vault access")
                        .arg(Arg::word("code").help("the 32-digit device code shown by AKDBX Remote")),
                    Parser::new("remote")
                        .summary("see and use an app or the whole device in a session allowed on the phone")
                        .arg(Arg::word("code").help("the 32-digit device code shown by AKDBX Remote"))
                        .arg(Arg::word("op").choices(&crate::cli::android::remote::NAMES))
                        .arg(
                            // A text can start with a dash.
                            Arg::word("values").rest().metavar("VALUE").help(
                                "tap or enter: an element REF of the last view, then \"anyway\" if only a clock or \
                                 timer changed; type: a REF, then the plain text that replaces the content of the \
                                 field, or - to read it from standard input (\"anyway\" after it also replaces a \
                                 text that the list shows cut); add: the same, for a text at the end of the \
                                 content; scroll: a REF, then forward or back; open: a package name from apps; \
                                 status: an optional request ID",
                            ),
                        ),
                    Parser::new("unpair")
                        .summary("revoke Android provider or Remote access")
                        .arg(Arg::word("code")),
                    Parser::new("pairing-status")
                        .summary("check active Android provider rights and pending approval")
                        .arg(Arg::word("code")),
                    Parser::new("devices").summary("list configured devices and whether each is reachable"),
                    Parser::new("inspect")
                        .summary("read-only: the focused app, its verified site and its text fields")
                        .arg(Arg::option("--device").required().help("device name from android devices"))
                        .arg(
                            Arg::option("--page")
                                .help("page value from a several-pages inspection, to read that one web \
                                       page's fields when an app shows several focused pages in its web view"),
                        ),
                    Parser::new("pin")
                        .summary("pin one field (two in login mode) for 30 seconds")
                        .arg(Arg::option("--device").required())
                        .arg(
                            Arg::option("--mode")
                                .choices(&[
                                    "login", "username", "password", "totp", "sms", "card", "identity",
                                    "read",
                                ])
                                .required(),
                        )
                        .arg(
                            Arg::option("--field")
                                .required()
                                .help("a field value from android inspect: the password field (login, \
                                       password), the username field (username), code field (totp or sms), \
                                       or selected card, identity or read field. Tap a page field first"),
                        )
                        .arg(
                            Arg::option("--purpose")
                                .help("card or identity field name, such as cc-number or email. tel-national \
                                       requires a Chrome input with that autocomplete token"),
                        )
                        .arg(
                            Arg::option("--username-field")
                                .help("field value of the username field; login mode only"),
                        )
                        .arg(
                            Arg::option("--page")
                                .help("page value from android inspect, to choose one web page when an app \
                                       shows several focused pages in its web view"),
                        )
                        .arg(
                            Arg::option("--app-site")
                                .help("exact HTTPS origin whose Digital Asset Links name this app; needed \
                                       for native fields of apps other than Chrome and Google account sign-in"),
                        ),
                    Parser::new("approve-app")
                        .summary("ask the user to approve that the focused app (package and signing key) may \
                                  receive one login in its web view; prints a private page link for the \
                                  user, who approves there with the vault passkey or master password")
                        .arg(
                            Arg::word("handle")
                                .help("fresh handle from akdbx search: the one login this app may receive"),
                        )
                        .arg(Arg::option("--device").required())
                        .arg(
                            Arg::option("--valid-minutes")
                                .of("minutes", types::minutes)
                                .metavar("N")
                                .help("keep the private page valid for N minutes (1 to 30); default: 5 (15 \
                                       for the blank new-entry page). The page stays single use"),
                        ),
                    Parser::new("google-sign-in")
                        .summary("open a new Google account sign-in, fill the entry's email, submit it, then \
                                  fill the password (and with --code the authenticator code) on the pages \
                                  Google shows next, in one run; @gmail.com accounts only")
                        .arg(
                            Arg::word("handle")
                                .help("fresh handle from akdbx search; its URL or an additional URL is \
                                       https://accounts.google.com"),
                        )
                        .arg(Arg::option("--device").required())
                        .arg(
                            Arg::flag("--code")
                                .help("also fill the entry's authenticator code if Google asks for it next"),
                        ),
                    Parser::new("fill")
                        .summary("fill the entry's login, username or password into the pinned field(s)")
                        .arg(Arg::word("handle").help("fresh handle from akdbx search"))
                        .arg(Arg::option("--target").required().help("token from android pin"))
                        .arg(
                            Arg::option("--mode")
                                .choices(&["login", "username", "password"])
                                .required()
                                .help("must be the mode of the pin"),
                        ),
                    Parser::new("fill-totp")
                        .summary("fill the entry's current authenticator code")
                        .arg(Arg::word("handle").help("fresh handle from akdbx search"))
                        .arg(Arg::option("--target").required().help("token from android pin"))
                        .arg(Arg::flag("--pending").help("use the pending key to confirm enrollment")),
                ],
            ),
    ]
}

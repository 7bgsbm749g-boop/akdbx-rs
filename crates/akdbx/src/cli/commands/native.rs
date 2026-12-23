use super::*;

pub(super) fn commands() -> Vec<Parser> {
    vec![
        Parser::new("list-native-fields")
            .summary("list opaque native window/control IDs; never reads values or labels")
            .arg(
                Arg::option("--pid")
                    .int()
                    .required()
                    .help("independently verified native application process"),
            ),
        Parser::new("pin-native-target")
            .summary("pin exact native controls; no Tab, global keyboard or clipboard")
            .arg(Arg::option("--window").required().help("fresh opaque window token from list-native-fields"))
            .arg(
                Arg::option("--control")
                    .int()
                    .required()
                    .help("focused control index; for login, focus password after discovering username"),
            )
            .arg(
                Arg::option("--username-control")
                    .int()
                    .help("index focused during discovery, required only for login"),
            )
            .arg(
                Arg::option("--mode")
                    .choices(&["username", "password", "login", "totp", "code", "card", "identity", "read"])
                    .required(),
            )
            .arg(
                Arg::option("--field")
                    .help("exact card or identity field purpose; required only for those modes"),
            )
            .arg(
                Arg::option("--service-url").required().help(
                    "caller-verified HTTPS service used by this native app; not browser URL attestation",
                ),
            ),
    ]
}

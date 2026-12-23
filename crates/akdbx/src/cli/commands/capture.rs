use super::*;

pub(super) fn commands() -> Vec<Parser> {
    vec![
        Parser::new("capture-secret")
            .summary(
                "save the text of a pinned read target (pin-password-target --mode read) as a protected \
                 field; returns only a receipt",
            )
            .arg(
                Arg::option("--target")
                    .required()
                    .help("fresh single-use read pin from pin-password-target --mode read"),
            )
            .arg(Arg::option("--field").required().help("custom field name, for example client_secret"))
            .arg(Arg::option("--title").required().help("exact verified entry metadata"))
            .arg(Arg::option("--username").required().help("exact verified entry metadata"))
            .arg(Arg::option("--url").required().help("exact verified entry metadata"))
            .arg(Arg::option("--group").required().help("exact verified entry metadata"))
            .one_of(
                true,
                [
                    Arg::option("--handle").help("fresh search handle of the existing entry to update"),
                    Arg::flag("--new").help("create a new secret record with this metadata"),
                ],
            )
            .arg(Arg::flag("--replace").help("explicitly replace an existing field of this name")),
        Parser::new("deliver-secret")
            .summary(
                "write a captured protected field to a sink configured at broker start; returns only a \
                 receipt",
            )
            .arg(Arg::option("--sink").required().help("sink name listed in status secret_sinks"))
            .arg(Arg::option("--field").required().help("field name; must equal the sink definition"))
            .arg(Arg::word("handle").help("fresh search handle of the entry that holds the field")),
        Parser::new("capture-totp")
            .summary(
                "save the TOTP setup key or otpauth URI shown in a pinned read target \
                 (pin-password-target --mode read) as the entry's pending authenticator; returns only a \
                 receipt",
            )
            .arg(
                Arg::option("--target")
                    .required()
                    .help("fresh single-use read pin on the element that shows the setup key"),
            )
            .arg(Arg::flag("--qr").help(
                "the pin is a QR read pin (pin-password-target --mode read --qr): \
                 the browser decodes the setup QR code, which must hold an \
                 otpauth://totp/ URI",
            ))
            .arg(
                Arg::option("--handle")
                    .required()
                    .help("fresh search handle of the existing entry for this site and account"),
            )
            .arg(Arg::option("--title").required().help("exact verified entry metadata"))
            .arg(Arg::option("--username").required().help("exact verified entry metadata"))
            .arg(Arg::option("--url").required().help("exact verified entry metadata"))
            .arg(Arg::option("--group").required().help("exact verified entry metadata")),
        Parser::new("commit-totp")
            .summary(
                "move the pending captured authenticator into the entry's otp field after the website \
                 accepted its code, or discard it; returns only a receipt",
            )
            .arg(Arg::option("--handle").required().help("fresh search handle of the entry"))
            .arg(Arg::option("--title").required().help("exact verified entry metadata"))
            .arg(Arg::option("--username").required().help("exact verified entry metadata"))
            .arg(Arg::option("--url").required().help("exact verified entry metadata"))
            .arg(Arg::option("--group").required().help("exact verified entry metadata"))
            .one_of(
                true,
                [
                    Arg::flag("--site-accepted").help("the website accepted a code of the pending key"),
                    Arg::flag("--discard").help("remove the pending key; the otp field is unchanged"),
                ],
            )
            .arg(Arg::flag("--replace").help("explicitly replace an existing otp field (kept in history)")),
    ]
}

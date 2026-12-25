use super::*;

pub(super) fn commands() -> Vec<Parser> {
    vec![
        Parser::new("approver")
            .summary("set up, remove or show the passkey that approves fills above the fill budget")
            .about(
                "With an approval passkey set up, a fill of an entry that was not filled in the last 30 \
                 days needs the user's approval after 3 new entries in a day. enroll and remove print a \
                 private link: the user confirms with a vault passkey or master password. Give the link \
                 only to the user.",
            )
            .commands(
                "approver_command",
                [
                    Parser::new("enroll")
                        .summary("print a private link to set up the passkey of a phone or a security key"),
                    Parser::new("remove").summary(
                        "print a private link to remove every approval passkey (fills then have no \
                         budget)",
                    ),
                    Parser::new("status").summary("show the fill budget and the open approvals (no secret)"),
                ],
            ),
        Parser::new("approve")
            .summary("print a private link where the user approves fills of these entries with the passkey")
            .about(
                "Run this after a fill was refused because of the fill budget, with the same handle. Give \
                 the private link to the user, then fill again after they approve.",
            )
            .arg(
                Arg::option("--handle")
                    .repeated()
                    .required()
                    .help("an entry handle from a search; repeat for up to 32 entries"),
            )
            .arg(
                Arg::option("--minutes")
                    .int()
                    .default(Value::Int(60))
                    .help("how long the approval lasts (1 to 1440; default 60)"),
            )
            .arg(
                Arg::option("--label")
                    .default_text("")
                    .help("what the task is (at most 80 characters); no secret"),
            ),
    ]
}

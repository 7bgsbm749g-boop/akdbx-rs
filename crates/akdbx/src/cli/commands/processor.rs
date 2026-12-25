use super::*;

pub(super) fn commands() -> Vec<Parser> {
    vec![
        Parser::new("processors")
            .summary("card payment processors: the built-in list and your own approved list in the vault")
            .about(
                "A card frame on another site takes card fields only when its exact HTTPS origin is on \
                 akdbx's built-in list or on your approved list in the vault. Only you approve an origin, \
                 on a private page with the vault passkey or master password.",
            )
            .commands(
                "processors_command",
                [
                    Parser::new("list").summary(
                        "show the built-in list, your approved list and your submission key (public \
                         data)",
                    ),
                    Parser::new("approve")
                        .summary(
                            "ask the user to approve one processor origin for every card and shop; \
                             prints a private page link for the user, who approves there with the vault \
                             passkey or master password",
                        )
                        .arg(
                            Arg::option("--origin").required().help(
                                "exact HTTPS origin of the card frame, such as https://pay.example.com",
                            ),
                        )
                        .arg(
                            Arg::option("--shop")
                                .required()
                                .help("HTTPS checkout page where the card frame was met"),
                        )
                        .arg(Arg::option("--valid-minutes").of("minutes", types::minutes).metavar("N").help(
                            "keep the private page valid for N minutes (1 to 30); default: 5 (15 \
                             for the blank new-entry page). The page stays single use",
                        )),
                    Parser::new("key").summary(
                        "make your submission key in the vault once and print its public key; a \
                         maintainer adds it to akdbx's card_processor_submitters file to trust it",
                    ),
                    Parser::new("send")
                        .summary(
                            "ask the user to sign a submission of one origin from the approved list to \
                             the built-in list (or, with --remove, a removal); prints a private page \
                             link",
                        )
                        .arg(Arg::option("--origin").required())
                        .arg(Arg::flag("--remove").help("ask to remove this origin from the built-in list"))
                        .arg(Arg::option("--valid-minutes").of("minutes", types::minutes).metavar("N").help(
                            "keep the private page valid for N minutes (1 to 30); default: 5 (15 \
                             for the blank new-entry page). The page stays single use",
                        )),
                    Parser::new("open-pr")
                        .summary(
                            "open the pull request for a signed submission with gh; it holds the \
                             origin, the date and the signature only",
                        )
                        .arg(
                            Arg::word("write_handle").help(
                                "write handle from processors approve or send, after the user approved",
                            ),
                        )
                        .arg(
                            Arg::option("--repo")
                                .default_text("7bgsbm749g-boop/akdbx-rs")
                                .help("GitHub repository (default 7bgsbm749g-boop/akdbx-rs)"),
                        ),
                ],
            ),
    ]
}

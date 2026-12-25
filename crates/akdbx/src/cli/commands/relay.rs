use super::*;

pub(super) fn commands() -> Vec<Parser> {
    vec![
        Parser::new("relay")
            .summary("open the private pages from any device through the akdbx relay (no open port)")
            .about(
                "The akdbx relay forwards encrypted connections to this broker. TLS ends in the broker, \
                 so the relay cannot read the master password. See docs/private-pages.md.",
            )
            .commands(
                "relay_command",
                [
                    Parser::new("enable")
                        .summary("register this broker, get its certificate and use the relay")
                        .arg(
                            Arg::option("--relay")
                                .dest("relay_url")
                                .default_text("https://relay.akdbx.link")
                                .help("relay control URL (default https://relay.akdbx.link)"),
                        ),
                    Parser::new("status")
                        .summary("show the relay name, origin, certificate expiry and connection; no secret"),
                    Parser::new("rotate")
                        .summary(
                            "register a new relay name and certificate, and use them at the next broker \
                             start (stop the broker first)",
                        )
                        .about(
                            "Registers a new name with the saved relay and gets its certificate. Each \
                             certificate is logged in public Certificate Transparency logs and counts \
                             toward the relay's weekly budget. The broker must be stopped; start it again \
                             and unlock the vault on the new origin.",
                        ),
                    Parser::new("disable").summary("stop using the relay at the next broker start").arg(
                        Arg::flag("--forget").help("also delete the saved name, secret, key and certificate"),
                    ),
                ],
            ),
    ]
}

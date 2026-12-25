use super::*;

pub(super) fn commands() -> Vec<Parser> {
    vec![
        Parser::new("subscribe-write")
            .summary(
                "resume through a one-shot HTTPS webhook when a private save page (password, TOTP, \
                 identity, card or cross-site URL approval) has a result",
            )
            .arg(Arg::word("write_handle"))
            .arg(
                Arg::option("--webhook-url-file")
                    .path()
                    .required()
                    .help("owned mode-0600 file containing the private callback URL"),
            ),
        Parser::new("write-subscription-status")
            .summary("inspect/cancel a one-shot save-page result subscription")
            .arg(Arg::word("subscription_id")),
        Parser::new("unsubscribe-write")
            .summary("inspect/cancel a one-shot save-page result subscription")
            .arg(Arg::word("subscription_id")),
    ]
}

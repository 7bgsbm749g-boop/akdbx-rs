use super::*;

pub(super) fn commands() -> Vec<Parser> {
    vec![
        Parser::new("subscribe-pairing")
            .summary("register a one-shot HTTPS webhook for browser or Android pairing")
            .arg(
                Arg::option("--webhook-url-file")
                    .path()
                    .required()
                    .help("owned mode-0600 file containing the private callback URL"),
            )
            .arg(Arg::option("--code").help(
                "use the 32-digit device field from android pair for Android; short codes \
                 (ABCD-EFGH) select browsers only; default: any browser",
            ))
            .arg(Arg::option("--ttl").int().default(Value::Int(0)).help(
                "0 waits until a pairing or cancel (default); 60–3600 seconds only for an \
                 explicitly time-limited wait",
            )),
        Parser::new("pairing-subscription-status")
            .summary("inspect/cancel a one-shot pairing subscription")
            .arg(Arg::word("subscription_id")),
        Parser::new("unsubscribe-pairing")
            .summary("inspect/cancel a one-shot pairing subscription")
            .arg(Arg::word("subscription_id")),
    ]
}

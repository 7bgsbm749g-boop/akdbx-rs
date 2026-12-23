use super::*;

pub(super) fn commands() -> Vec<Parser> {
    vec![
        Parser::new("sms-add-source")
            .summary(
                "add a phone number that forwards verification texts; returns a private setup page or \
                 fills the webhook URL",
            )
            .arg(
                Arg::word("name")
                    .of("_name", types::source_name)
                    .help("short label, for example iphone or twilio-us"),
            )
            .arg(Arg::option("--kind").choices(&["shortcut", "twilio", "webhook"]).required().help(
                "shortcut: your own iPhone (iOS Shortcuts automation; recommended); twilio: a \
                 Twilio virtual number; webhook: any other service that can POST",
            ))
            .arg(Arg::flag("--replace").help("issue a new webhook URL for an existing source"))
            .arg(Arg::option("--target").help(
                "fresh pin-code-target token for a webhook-url field: type the URL there instead \
                 of returning a setup page (for example the Twilio Console)",
            )),
        Parser::new("sms-test-page")
            .summary("test an existing source on a private page without changing its webhook URL")
            .arg(Arg::word("name").of("_name", types::source_name)),
        Parser::new("sms-remove-source")
            .summary("remove an SMS source; its webhook URL stops working")
            .arg(Arg::word("name").of("_name", types::source_name)),
        Parser::new("sms-sources").summary("list SMS sources (names and kinds; never tokens)"),
        Parser::new("sms-wait")
            .summary(
                "list received verification texts (masked previews, no codes); optionally wait for the \
                 first one",
            )
            .one_of(
                false,
                [
                    Arg::option("--since")
                        .float()
                        .help("only texts received at or after this Unix time (seconds)"),
                    Arg::option("--recent")
                        .int()
                        .metavar("SECONDS")
                        .help("only texts from the last SECONDS seconds"),
                ],
            )
            .arg(Arg::option("--source").of("_name", types::source_name).help(
                "only texts from this source. With --since or --recent, an empty iPhone wait can \
                 report the last request result in that window",
            ))
            .arg(
                Arg::option("--timeout")
                    .int()
                    .default(Value::Int(0))
                    .help("wait up to this many seconds (0-300) for the first matching text; default 0"),
            ),
        Parser::new("pin-code-target")
            .summary(
                "pin one focused HTTPS input for a verification code (or a webhook URL); cdp or \
                 extension route",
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
            .one_of(
                true,
                [
                    Arg::option("--frame-url").help("exact frame URL (the top URL for a main-frame field)"),
                    Arg::option("--frame-url-file").path().metavar("PATH").help(
                        "owned private file (mode 0600, at most 4096 bytes) that holds the --frame-url \
                         value; use it when the URL contains a token. The URL is never printed",
                    ),
                ],
            )
            .arg(
                Arg::option("--field")
                    .choices(&["one-time-code", "webhook-url"])
                    .default_text("one-time-code"),
            )
            .arg(Arg::option("--route").choices(&["cdp", "extension"]).help(
                "cdp (debugging port) or extension (paired browser extension 0.13.0+; --page-id \
                 CHANNEL.TAB and the browser's document id from list-password-frames --route \
                 extension); default: the broker's",
            ))
            .arg(Arg::option("--browser-slot").metavar("SLOT").help(
                "agent desktop slot whose Chrome holds the page (cdp route), for example slot2; \
                 default: $AGENT_DESKTOP_SLOT. Required when the broker runs with \
                 --browser-profile-root",
            )),
        Parser::new("fill-sms-code")
            .summary("fill the code of one received text; returns no code")
            .arg(Arg::word("message").help("message id from sms-wait"))
            .arg(Arg::option("--target").required().help(
                "fresh pin-code-target, native code control, Android pin --mode sms, or window \
                 pin-target token",
            ))
            .one_of(
                false,
                [
                    Arg::option("--target-url").help(
                        "independently verified HTTPS challenge URL; required with an Android or \
                         window pin-target token",
                    ),
                    Arg::option("--target-url-file").path().metavar("PATH").help(
                        "owned private file (mode 0600, at most 4096 bytes) that holds the \
                         --target-url value; use it when the URL contains a token. The URL is never \
                         printed",
                    ),
                ],
            ),
        Parser::new("subscribe-sms")
            .summary(
                "register a one-shot HTTPS webhook for the next verification text (event \
                 akdbx.sms-received with the message id; never the code)",
            )
            .arg(
                Arg::option("--webhook-url-file")
                    .path()
                    .required()
                    .help("owned mode-0600 file containing the private callback URL"),
            )
            .arg(
                Arg::option("--source")
                    .of("_name", types::source_name)
                    .help("only texts from this source; default: any source"),
            )
            .one_of(
                false,
                [
                    Arg::option("--since")
                        .float()
                        .help("a text already received at or after this Unix time sends the event at once"),
                    Arg::option("--recent")
                        .int()
                        .metavar("SECONDS")
                        .help("a text already received in the last SECONDS seconds sends the event at once"),
                    Arg::flag("--any-text").help(
                        "for a setup or test page: wake on the next text this --source forwards, with \
                         or without a code; the event adds the text's result (0.53.0+)",
                    ),
                ],
            )
            .arg(Arg::option("--ttl").int().default(Value::Int(0)).help(
                "0 waits until a text or cancel (default); 60–3600 seconds only for an explicitly \
                 time-limited wait",
            )),
        Parser::new("sms-subscription-status")
            .summary("inspect/cancel a one-shot SMS subscription")
            .arg(Arg::word("subscription_id")),
        Parser::new("unsubscribe-sms")
            .summary("inspect/cancel a one-shot SMS subscription")
            .arg(Arg::word("subscription_id")),
    ]
}

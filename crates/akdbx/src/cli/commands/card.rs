use super::*;

pub(super) fn commands() -> Vec<Parser> {
    vec![
        Parser::new("subscribe-card-save")
            .summary("resume through a one-shot HTTPS webhook after a private card save result")
            .arg(Arg::word("write_handle"))
            .arg(Arg::option("--webhook-url-file").path().required()),
        Parser::new("card-save-subscription-status")
            .summary("inspect/cancel a one-shot card-save subscription")
            .arg(Arg::word("subscription_id")),
        Parser::new("unsubscribe-card-save")
            .summary("inspect/cancel a one-shot card-save subscription")
            .arg(Arg::word("subscription_id")),
        Parser::new("create-card")
            .summary("prepare a private card save page")
            .arg(Arg::option("--title").required())
            .arg(Arg::option("--group").required())
            .arg(Arg::option("--valid-minutes").of("minutes", types::minutes).metavar("N").help(
                "keep the private page valid for N minutes (1 to 30); default: 5 (15 for the blank \
                 new-entry page). The page stays single use",
            )),
        Parser::new("update-card")
            .summary("prepare a private card save page")
            .arg(Arg::word("handle"))
            .arg(Arg::option("--title").required())
            .arg(Arg::option("--group").required())
            .arg(Arg::option("--valid-minutes").of("minutes", types::minutes).metavar("N").help(
                "keep the private page valid for N minutes (1 to 30); default: 5 (15 for the blank \
                 new-entry page). The page stays single use",
            )),
        Parser::new("edit-card")
            .summary("change only a saved card's cardholder name; never the number, expiry or code")
            .about(
                "Change only the cardholder name of the card that a fresh search-cards handle selects. \
                 The number, expiry and security code are never read into output or changed. The receipt \
                 never repeats the name.",
            )
            .arg(Arg::word("handle"))
            .arg(Arg::option("--title").required().help("the card's exact title from search-cards"))
            .arg(Arg::option("--group").required().help("the card's exact group from search-cards"))
            .arg(Arg::option("--name").required().help("the new cardholder name, as printed on the card")),
        Parser::new("search-cards")
            .summary("find cards by non-secret label, brand or last four digits")
            .arg(Arg::word("query").optional().default_text("")),
        Parser::new("pin-card-target")
            .summary("pin one exact HTTPS DOM payment field; no keyboard delivery")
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
                false,
                [
                    Arg::option("--frame-url")
                        .help("exact frame URL; required on the cdp route, optional on the extension route"),
                    Arg::option("--frame-url-file").path().metavar("PATH").help(
                        "owned private file (mode 0600, at most 262144 bytes) that holds the \
                         --frame-url value; use it when the URL contains a token. The URL is never \
                         printed",
                    ),
                ],
            )
            .arg(
                Arg::option("--field")
                    .choices(&["cc-name", "cc-number", "cc-exp-month", "cc-exp-year", "cc-exp", "cc-csc"])
                    .required(),
            )
            .arg(Arg::option("--processor").hidden())
            .arg(
                Arg::option("--field-purpose")
                    .choices(&["cc-number", "cc-csc", "cc-exp", "cc-exp-month", "cc-exp-year", "cc-name"])
                    .metavar("FIELD")
                    .help(
                        "you verified on the page that the field takes this card detail (the same value as \
                         --field); accepts a field with no autocomplete token or only \"on\", an expiry \
                         month or year dropdown button, and for cc-name the generic \"name\" token; a \
                         token for another detail still refuses",
                    ),
            )
            .arg(
                Arg::flag("--allow-autocomplete-off")
                    .help("with --field-purpose: also accept autocomplete=\"off\""),
            )
            .arg(Arg::option("--route").choices(&["cdp", "extension"]).help(
                "cdp (debugging port) or extension (paired browser extension); default: the \
                 broker's",
            ))
            .arg(Arg::option("--browser-slot").metavar("SLOT").help(
                "agent desktop slot whose Chrome holds the page (cdp route), for example slot2; \
                 default: $AGENT_DESKTOP_SLOT. Required when the broker runs with \
                 --browser-profile-root",
            )),
        Parser::new("fill-card")
            .summary("fill only the pinned card field; never types keys or submits")
            .arg(Arg::word("handle"))
            .arg(Arg::option("--target").required())
            .arg(
                Arg::option("--field")
                    .choices(&["cc-name", "cc-number", "cc-exp-month", "cc-exp-year", "cc-exp", "cc-csc"])
                    .required(),
            )
            .arg(Arg::option("--format").choices(&["MM/YY", "MM/YYYY", "YY", "YYYY"])),
    ]
}

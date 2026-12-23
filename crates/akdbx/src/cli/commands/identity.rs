use super::*;

pub(super) fn commands() -> Vec<Parser> {
    vec![
        Parser::new("create-identity")
            .summary("prepare a private identity and address save page")
            .arg(Arg::option("--title").required().help("non-secret label"))
            .arg(Arg::option("--group").required().help("existing group path"))
            .arg(
                Arg::option("--fields")
                    .of("field_list", types::identity_fields)
                    .metavar("FIELD[,FIELD...]")
                    .help(
                        "show only these fields on the private page. The default excludes bday (date of \
                         birth). Fields: name, given-name, additional-name, family-name, address-line1, \
                         address-line2, address-line3, address-level2, address-level1, postal-code, \
                         country, country-name, tel, email, bday",
                    ),
            )
            .arg(Arg::option("--valid-minutes").of("minutes", types::minutes).metavar("N").help(
                "keep the private page valid for N minutes (1 to 30); default: 5 (15 for the blank \
                 new-entry page). The page stays single use",
            )),
        Parser::new("update-identity")
            .summary("prepare a private page that adds or changes chosen fields of one identity")
            .arg(Arg::word("handle").help("fresh handle from search-identities"))
            .arg(Arg::option("--title").required().help("exact title of the selected identity"))
            .arg(Arg::option("--group").required().help("exact group path of the selected identity"))
            .arg(
                Arg::option("--fields")
                    .of("field_list", types::identity_fields)
                    .metavar("FIELD[,FIELD...]")
                    .required()
                    .help(
                        "the fields to add or change, for example bday. Fields: name, given-name, \
                         additional-name, family-name, address-line1, address-line2, address-line3, \
                         address-level2, address-level1, postal-code, country, country-name, tel, email, \
                         bday",
                    ),
            )
            .arg(Arg::option("--valid-minutes").of("minutes", types::minutes).metavar("N").help(
                "keep the private page valid for N minutes (1 to 30); default: 5 (15 for the blank \
                 new-entry page). The page stays single use",
            )),
        Parser::new("search-identities")
            .summary("find identities by non-secret label")
            .arg(Arg::word("query"))
            .arg(Arg::option("--group").help("limit matches to this exact group path"))
            .arg(Arg::flag("--exact").help("match the entire label, including case")),
        Parser::new("pin-identity-target")
            .summary("pin one focused HTTPS identity field")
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
            .arg(Arg::flag("--address-processor").help(
                "allow this identity field in the exact checkout frame of a listed or approved \
                 processor",
            ))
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
                    .choices(&[
                        "name",
                        "given-name",
                        "additional-name",
                        "family-name",
                        "address-line1",
                        "address-line2",
                        "address-line3",
                        "address-level2",
                        "address-level1",
                        "postal-code",
                        "country",
                        "country-name",
                        "tel",
                        "email",
                        "street-address",
                        "tel-national",
                        "bday",
                        "bday-day",
                        "bday-month",
                        "bday-year",
                    ])
                    .required()
                    .help(
                        "use bday for a whole date or bday-day, bday-month or bday-year for one part. Use \
                         tel-national only for an input marked autocomplete=\"tel-national\"",
                    ),
            )
            .arg(
                Arg::option("--field-purpose")
                    .choices(&[
                        "name",
                        "given-name",
                        "additional-name",
                        "family-name",
                        "address-line1",
                        "address-line2",
                        "address-line3",
                        "address-level2",
                        "address-level1",
                        "postal-code",
                        "country",
                        "country-name",
                        "tel",
                        "email",
                        "street-address",
                        "bday",
                        "bday-day",
                        "bday-month",
                        "bday-year",
                    ])
                    .metavar("FIELD")
                    .help(
                        "you verified on the page that the field takes this detail (the same value as \
                         --field); accepts a field with no autocomplete token or only \"on\"; a token for \
                         another detail still refuses",
                    ),
            )
            .arg(
                Arg::flag("--allow-autocomplete-off")
                    .help("with --field-purpose: also accept autocomplete=\"off\""),
            )
            .arg(Arg::option("--phone-digit").int().metavar("N").help(
                "with --field tel and --of-last: pin one single-character box (maxlength 1) of a \
                 split \"last digits of your number\" challenge; the fill writes only digit N, \
                 counted from 1, of the last --of-last digits of the saved number",
            ))
            .arg(Arg::option("--of-last").int().metavar("M").help(
                "with --phone-digit: how many last digits the page names (2 to 8); the page must \
                 have one single-character box for each of them, the known digits included; never \
                 the count of empty boxes alone",
            ))
            .arg(Arg::option("--route").choices(&["cdp", "extension"]).help(
                "cdp (debugging port) or extension (paired browser extension); default: the \
                 broker's",
            ))
            .arg(Arg::option("--browser-slot").metavar("SLOT").help(
                "agent desktop slot whose Chrome holds the page (cdp route), for example slot2; \
                 default: $AGENT_DESKTOP_SLOT. Required when the broker runs with \
                 --browser-profile-root",
            )),
        Parser::new("fill-identity")
            .summary("fill the pinned identity field")
            .arg(Arg::word("handle"))
            .arg(Arg::option("--target").required())
            .arg(
                Arg::option("--field")
                    .choices(&[
                        "name",
                        "given-name",
                        "additional-name",
                        "family-name",
                        "address-line1",
                        "address-line2",
                        "address-line3",
                        "address-level2",
                        "address-level1",
                        "postal-code",
                        "country",
                        "country-name",
                        "tel",
                        "email",
                        "street-address",
                        "tel-national",
                        "bday",
                        "bday-day",
                        "bday-month",
                        "bday-year",
                    ])
                    .required()
                    .help("match the pin; tel-national needs --format national and --calling-code"),
            )
            .arg(Arg::flag("--notify-page").help(
                "send input and change events after filling, or one beforeinput event for an \
                 editable date segment. A page handler may submit the form",
            ))
            .arg(Arg::option("--format").choices(&["national", "international"]).help(
                "for tel and tel-national: national fills the national significant number (digits \
                 only: no +, calling code or trunk 0); international fills + calling code and that \
                 number; the saved value stays as it is",
            ))
            .arg(Arg::option("--calling-code").metavar("DIGITS").help(
                "with --format: the country calling code the page's country picker shows, for \
                 example 44 for +44; required for tel-national and for a saved number with a trunk \
                 0 (07...). A saved international number must have that code",
            )),
    ]
}

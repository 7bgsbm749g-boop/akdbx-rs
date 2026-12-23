use super::*;

pub(super) fn commands() -> Vec<Parser> {
    vec![
        Parser::new("site-access")
            .summary(
                "look up a website in the shared site-access database before sign-in, sign-up or \
                 checkout, and record attempts",
            )
            .about(
                "The shared site-access database records how automated sign-ins, sign-ups and checkouts \
                 went on each website: the bot check, the result and the exact setup. Records are \
                 anonymized and hold no free text. See the akdbx skill, \"Website checks\".",
            )
            .commands(
                "site_access_command",
                [
                    Parser::new("lookup")
                        .summary("show the setups that passed and failed on a site")
                        .arg(Arg::word("site").help("domain or URL, for example npmjs.com"))
                        .arg(
                            Arg::option("--action")
                                .once()
                                .choices(&["sign_in", "sign_up", "checkout"])
                                .required()
                                .help(
                                    "Choose one action for this step. sign_in = log in to an existing \
                                     account. sign_up = create a new account. checkout = pay or place an \
                                     order.",
                                ),
                        )
                        .arg(
                            Arg::option("--default-setup")
                                .metavar("FILE")
                                .help("rank against this setup instead of the saved one"),
                        )
                        .arg(
                            Arg::option("--attempts")
                                .int()
                                .metavar("N")
                                .default(Value::Int(0))
                                .help("also show the N most recent attempts (at most 50)"),
                        )
                        .arg(Arg::option("--service").help(
                            "service URL (default https://data.akdbx.link, or \
                             $AKDBX_SITE_ACCESS_URL)",
                        )),
                    Parser::new("submit")
                        .summary("sign and send attempt records (one JSON object, or JSON lines)")
                        .arg(Arg::word("file").help("record file, or '-' for stdin"))
                        .arg(Arg::flag("--user-approved").help(
                            "the user said yes to sharing these records now (needed when the \
                             preference is \"ask\")",
                        ))
                        .arg(Arg::flag("--check").help("only check the records; send nothing"))
                        .arg(Arg::option("--service")),
                    Parser::new("withdraw")
                        .summary(
                            "remove records that this install sent (by record_id), for example to send \
                             a corrected record instead",
                        )
                        .about(
                            "Only the install that sent a record can withdraw it: the request is signed \
                             with the same key. All ids or none are removed. The answer holds the removed \
                             records, so a corrected copy can be sent with `submit`.",
                        )
                        .arg(
                            Arg::word("record_ids")
                                .many()
                                .metavar("RECORD_ID")
                                .help("a record_id that submit printed"),
                        )
                        .arg(Arg::option("--save").path().metavar("FILE").help(
                            "also write the removed records to this new file, one JSON object per \
                             line",
                        ))
                        .arg(Arg::option("--service")),
                    Parser::new("contribute")
                        .summary("show or set whether attempts are shared: always, never or ask")
                        .arg(Arg::word("value").optional().choices(&["ask", "always", "never"])),
                    Parser::new("default-setup")
                        .summary("show or save this host's default setup (partial is fine)")
                        .one_of(
                            false,
                            [
                                Arg::option("--set")
                                    .metavar("FILE")
                                    .help("save the setup in FILE ('-' for stdin)"),
                                Arg::flag("--clear"),
                            ],
                        ),
                    Parser::new("template")
                        .summary("print an attempt record to fill in, with the default setup filled"),
                    Parser::new("schema").summary("print every field and its allowed values"),
                    Parser::new("key")
                        .summary("show this install's public signing-key fingerprint (no secret)"),
                    Parser::new("reset")
                        .summary(
                            "remove all traces of sites and their check vendors from a stopped browser \
                             profile, then prove it with a raw scan",
                        )
                        .about(
                            "The browser that uses the profile must be stopped. Works on Chromium-family \
                             user-data folders (Chrome, Chromium, Helium, Edge, Brave) and Firefox \
                             profiles. Prints names and counts only, never values. Ends with clean: true \
                             only when the raw scan of every file and every LevelDB record (live and \
                             deleted) finds nothing.",
                        )
                        .arg(Arg::word("sites").many().metavar("SITE"))
                        .arg(
                            Arg::option("--profile")
                                .path()
                                .required()
                                .help("the browser user-data folder or Firefox profile"),
                        )
                        .arg(Arg::option("--profile-directory").metavar("NAME").help(
                            "the Chromium profile folder the attempt used (Default, Profile 1, \
                             ...); required when the user-data folder holds several, so the others \
                             are not changed",
                        ))
                        .arg(
                            Arg::option("--vendor")
                                .dest("vendors")
                                .repeated()
                                .choices(&[
                                    "datadome",
                                    "cloudflare",
                                    "turnstile",
                                    "human",
                                    "akamai",
                                    "kasada",
                                    "arkose",
                                    "recaptcha",
                                    "hcaptcha",
                                    "imperva",
                                    "aws_waf",
                                    "fastly",
                                    "site_own",
                                    "other",
                                ])
                                .help(
                                    "a check vendor whose traces go everywhere in the profile (repeat; \
                                     default: datadome and cloudflare)",
                                ),
                        )
                        .arg(Arg::flag("--no-vendors").help("remove only the sites"))
                        .arg(Arg::option("--extra-dir").repeated().path().default(Value::List(vec![])).help(
                            "also clear this cache folder (Firefox's disk cache lives outside the \
                             profile)",
                        ))
                        .arg(Arg::flag("--dry-run"))
                        .arg(Arg::flag("--force-unlocked").help(
                            "go on when the profile lock cannot be checked (not Linux) and you \
                             stopped the browser",
                        )),
                ],
            ),
    ]
}

use super::*;

pub(super) fn commands() -> Vec<Parser> {
    vec![
        Parser::new("pin-passkey")
            .summary("arm one browser tab document for the next WebAuthn (passkey or security key) request \
                      of the website, answered from the selected entry; returns a target")
            .arg(
                Arg::option("--mode")
                    .choices(&["create", "get"])
                    .required()
                    .help("create: register a new passkey or security key (saved as pending); get: sign in \
                           or confirm with the entry's saved passkey"),
            )
            .arg(
                Arg::option("--page-id")
                    .required()
                    .help("from list-password-frames --route extension (main frame only)"),
            )
            .arg(
                Arg::option("--frame-id")
                    .required()
                    .help("from list-password-frames --route extension (main frame only)"),
            )
            .one_of(
                true,
                [
                    Arg::option("--top-url").help("exact observed top-level page URL"),
                    Arg::option("--top-url-file")
                        .path()
                        .metavar("PATH")
                        .help("owned private file (mode 0600, at most 4096 bytes) that holds the --top-url \
                               value; use it when the URL contains a token. The URL is never printed"),
                ],
            )
            .arg(
                Arg::option("--rp-id")
                    .help("exact relying party ID the site must ask for; default for create: any ID that \
                           WebAuthn allows for the page origin; get always uses the ID saved with the passkey"),
            )
            .arg(Arg::option("--handle").required().help("fresh search handle of the site entry"))
            .arg(Arg::option("--title").required().help("exact verified entry metadata"))
            .arg(Arg::option("--username").required().help("exact verified entry metadata"))
            .arg(Arg::option("--url").required().help("exact verified entry metadata"))
            .arg(Arg::option("--group").required().help("exact verified entry metadata"))
            .arg(
                Arg::option("--route")
                    .choices(&["extension"])
                    .default_text("extension")
                    .help("only the paired extension answers WebAuthn"),
            ),
        Parser::new("passkey-result")
            .summary("the receipt of a passkey pin after the page asked: pending, signed, refused, expired, \
                      or waiting")
            .arg(Arg::option("--target").required().help("target from pin-passkey"))
            .arg(
                Arg::option("--timeout")
                    .int()
                    .default(Value::Int(30))
                    .help("seconds to wait for the page (0 to 60; default 30)"),
            ),
        Parser::new("commit-passkey")
            .summary("save the pending passkey in the entry (KeePassXC format) after the website accepted \
                      it, or discard it; returns only a receipt")
            .arg(Arg::option("--handle").required().help("fresh search handle of the entry"))
            .arg(Arg::option("--title").required().help("exact verified entry metadata"))
            .arg(Arg::option("--username").required().help("exact verified entry metadata"))
            .arg(Arg::option("--url").required().help("exact verified entry metadata"))
            .arg(Arg::option("--group").required().help("exact verified entry metadata"))
            .one_of(
                true,
                [
                    Arg::flag("--site-accepted").help("the website shows the new key as added"),
                    Arg::flag("--discard").help("remove the pending passkey; saved passkeys are unchanged"),
                ],
            )
            .arg(Arg::flag("--replace").help("explicitly replace the entry's passkey (kept in history)")),
    ]
}

use super::*;

pub(super) fn commands() -> Vec<Parser> {
    vec![
        Parser::new("namecheap-page")
            .summary("inspect IP controls or pin the existing API key in a paired extension")
            .arg(Arg::option("--page-id").required())
            .arg(Arg::option("--frame-id").required().help("main_frame_id from list-password-frames"))
            .arg(
                Arg::option("--top-url")
                    .choices(&[
                        "https://ap.www.namecheap.com/settings/tools/apiaccess/",
                        "https://ap.www.namecheap.com/settings/tools/apiaccess",
                        "https://ap.www.namecheap.com/settings/tools/apiaccess/whitelisted-ips",
                        "https://ap.www.namecheap.com/settings/tools/apiaccess/whitelisted-ips/",
                    ])
                    .default_text("https://ap.www.namecheap.com/settings/tools/apiaccess/"),
            )
            .one_of(
                true,
                [
                    Arg::flag("--pin-key").help("make a single-use read pin for capture-secret"),
                    Arg::option("--client-ip")
                        .help("check this IPv4 address and return visible controls in viewport CSS pixels"),
                ],
            ),
        Parser::new("namecheap-domains")
            .summary("call production domains.getList once and return only the total")
            .arg(Arg::option("--client-ip").required().help("approved IPv4 address of the broker"))
            .arg(Arg::word("handle").help("fresh search handle of the login with the captured key")),
    ]
}

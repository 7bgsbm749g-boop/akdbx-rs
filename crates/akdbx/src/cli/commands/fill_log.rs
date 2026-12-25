use super::*;

pub(super) fn commands() -> Vec<Parser> {
    vec![
        Parser::new("fill-session")
            .summary("open or close a fill session: the fills of one task, for review at its end")
            .about(
                "start prints a session ID. Name it on every fill of the task with the environment \
                 variable AKDBX_FILL_SESSION=ID. end closes the session and prints its fills, and the \
                 fills that named no session while it was open or since the previous review. Tell the \
                 user about any fill that you did not ask for.",
            )
            .commands(
                "fill_session_command",
                [
                    Parser::new("start").summary("open a session and print its ID").arg(
                        Arg::option("--label")
                            .default_text("")
                            .help("short text that says what the task is (at most 80 characters); no secret"),
                    ),
                    Parser::new("end")
                        .summary("close a session and print its review")
                        .arg(Arg::word("session").help("the ID that start printed")),
                ],
            ),
        Parser::new("fill-log")
            .summary("print the broker's log of secret deliveries (no secret values)")
            .arg(
                Arg::option("--after")
                    .int()
                    .default(Value::Int(0))
                    .help("print only lines after this line ID"),
            ),
    ]
}

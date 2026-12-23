use super::*;

pub(super) fn commands() -> Vec<Parser> {
    vec![
        Parser::new("codename")
            .summary(
                "name this broker on its pairing, approval and unlock pages (default: the computer name)",
            )
            .commands(
                "codename_command",
                [
                    Parser::new("show").summary("print the shown name, the codename and the computer name"),
                    Parser::new("set")
                        .summary("set the codename (1 to 40 characters); pages show it at once")
                        .arg(Arg::word("name")),
                    Parser::new("clear").summary("remove the codename; pages show the computer name again"),
                ],
            ),
    ]
}

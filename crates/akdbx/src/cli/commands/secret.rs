use super::*;

pub(super) fn commands() -> Vec<Parser> {
    vec![
        Parser::new("save-secret")
            .summary(
                "save a secret from stdin or a file into a new entry, or into a selected entry with a \
                 fresh search handle; the value is never shown",
            )
            .about(
                "save a secret from stdin or a file into a new entry, or into a selected entry with a \
                 fresh search handle; the value is never shown. Exactly one trailing line ending (LF or \
                 CRLF) is removed; the rest is stored exactly in the protected Password field. Pipe the \
                 value, for example: sudo cat FILE | akdbx save-secret --stdin ...",
            )
            .arg(
                Arg::option("--title")
                    .required()
                    .help("exact destination metadata (for an update: the selected entry's exact metadata)"),
            )
            .arg(
                Arg::option("--username")
                    .required()
                    .help("exact destination metadata (for an update: the selected entry's exact metadata)"),
            )
            .arg(
                Arg::option("--url")
                    .required()
                    .help("exact destination metadata (for an update: the selected entry's exact metadata)"),
            )
            .arg(
                Arg::option("--group")
                    .required()
                    .help("exact destination metadata (for an update: the selected entry's exact metadata)"),
            )
            .one_of(
                true,
                [
                    Arg::flag("--stdin").help("read the secret from piped standard input (not a terminal)"),
                    Arg::option("--file")
                        .help("read the secret from this regular file; symbolic links are refused"),
                ],
            )
            .arg(Arg::word("handle").optional().help(
                "optional fresh search handle: replace that entry's password (old value kept in \
                 history)",
            )),
    ]
}

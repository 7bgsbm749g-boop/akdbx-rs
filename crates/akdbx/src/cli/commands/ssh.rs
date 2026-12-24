use super::*;

pub(super) fn commands() -> Vec<Parser> {
    vec![
        Parser::new("ssh")
            .summary(
                "SSH keys in the vault: list, create, use with ssh and sign Git commits; private keys \
                 stay in the broker",
            )
            .commands(
                "ssh_command",
                [
                    Parser::new("list").summary(
                        "list SSH-key entries (KeeAgent format): public key, fingerprint and \
                         whether the agent offers it",
                    ),
                    Parser::new("generate")
                        .summary("create a new key entry in the vault; prints only its public key")
                        .arg(Arg::option("--title").required().help("title of the new entry"))
                        .arg(
                            Arg::option("--group")
                                .required()
                                .help("existing group path, '' for the top level"),
                        )
                        .arg(
                            Arg::option("--username")
                                .default_text("")
                                .help("optional account name for the entry"),
                        )
                        .arg(
                            Arg::option("--type")
                                .dest("key_type")
                                .choices(&["ed25519", "ecdsa-p256", "rsa-4096"])
                                .default_text("ed25519")
                                .help("key type (default ed25519)"),
                        ),
                    Parser::new("env")
                        .summary(
                            "print the SSH_AUTH_SOCK setting for the broker's agent (eval it in a POSIX \
                             shell, or Invoke-Expression in PowerShell)",
                        )
                        .arg(
                            Arg::option("--shell")
                                .choices(&["sh", "fish", "powershell"])
                                .default_text(if cfg!(windows) { "powershell" } else { "sh" }),
                        ),
                    Parser::new("git-setup")
                        .summary("make Git sign commits with a vault key through the broker agent")
                        .arg(
                            Arg::option("--key")
                                .required()
                                .help("key fingerprint (SHA256:...) or exact entry title from ssh list"),
                        )
                        .one_of(
                            false,
                            [
                                Arg::flag("--global")
                                    .dest("global_scope")
                                    .help("set it for all repositories of this user"),
                                Arg::option("--repo")
                                    .path()
                                    .help("repository to set it for (default: the current directory)"),
                            ],
                        )
                        .arg(
                            Arg::off_flag("--no-sign-commits")
                                .dest("sign_commits")
                                .help("set the signing key but do not sign every commit (use git commit -S)"),
                        )
                        .arg(Arg::flag("--sign-tags").help("also sign every annotated tag"))
                        .arg(Arg::option("--email").help(
                            "principal for the allowed-signers file (default: git config \
                             user.email)",
                        )),
                ],
            ),
    ]
}

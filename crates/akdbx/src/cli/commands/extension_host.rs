use super::*;

pub(super) fn commands() -> Vec<Parser> {
    vec![
        Parser::new("extension")
            .summary("install the akdbx browser extension host, or build the generic extension")
            .commands(
                "extension_command",
                [
                    Parser::new("install")
                        .summary("install the native-messaging host for one browser (this user only)")
                        .arg(
                            Arg::option("--browser")
                                .choices(&["helium", "chrome", "edge", "chromium", "brave", "firefox"])
                                .required(),
                        )
                        .arg(Arg::option("--manifest-dir").path().help(
                            "manifest folder (Windows registers this path for all profiles of this \
                             user)",
                        ))
                        .arg(Arg::option("--firefox-package").choices(&["native", "snap", "flatpak"]).help(
                            "check the native messaging bridge for confined Firefox before \
                             installing",
                        ))
                        .arg(Arg::option("--python").path().help(
                            "interpreter that the launcher runs; it must import this akdbx \
                             (checked). Default: the interpreter of this CLI",
                        )),
                    Parser::new("uninstall")
                        .summary("uninstall the native-messaging host for one browser (this user only)")
                        .arg(
                            Arg::option("--browser")
                                .choices(&["helium", "chrome", "edge", "chromium", "brave", "firefox"])
                                .required(),
                        )
                        .arg(Arg::option("--manifest-dir").path().help(
                            "manifest folder (Windows registers this path for all profiles of this \
                             user)",
                        )),
                    Parser::new("refresh")
                        .summary(
                            "point every installed host launcher at this akdbx (run after an update \
                             moves akdbx)",
                        )
                        .arg(Arg::option("--python").path().help(
                            "interpreter that the launcher runs; it must import this akdbx \
                             (checked). Default: the interpreter of this CLI",
                        )),
                    Parser::new("build")
                        .summary(
                            "write the generic unpacked extension to a folder (load it unpacked); the \
                             same for every user",
                        )
                        .arg(Arg::option("--output").path().required())
                        .arg(
                            Arg::option("--browser")
                                .choices(&["helium", "chrome", "edge", "chromium", "brave", "firefox"])
                                .default_text("chrome")
                                .help("extension format to build (default: chrome; Firefox requires 153+)"),
                        ),
                    Parser::new("pack")
                        .summary(
                            "write the generic extension as one ZIP with manifest.json at its root (the \
                             release asset)",
                        )
                        .arg(Arg::option("--output").path().required().help(
                            "ZIP file to write; an existing file with other contents is never \
                             replaced",
                        ))
                        .arg(
                            Arg::option("--browser")
                                .choices(&["helium", "chrome", "edge", "chromium", "brave", "firefox"])
                                .default_text("chrome")
                                .help(
                                    "extension format (default: chrome; firefox gives the archive that \
                                     Mozilla signs)",
                                ),
                        ),
                    Parser::new("info")
                        .summary("show the extension ID, host name and per-browser host locations"),
                ],
            ),
    ]
}

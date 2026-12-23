use super::*;
use crate::testing::private_folder;

fn parser() -> Parser {
    let level = Arg::option("--level").int().default(Value::Int(3));
    Parser::new("tool").about("A tool").arg(Arg::option("--socket").path()).commands(
        "command",
        [
            Parser::new("send")
                .summary("send files")
                .arg(Arg::word("files").many())
                .arg(level)
                .arg(Arg::option("--label"))
                .arg(Arg::option("--late").choices(&["yes", "no"]))
                .arg(Arg::switch("--color"))
                .arg(Arg::option("--only").repeated()),
            Parser::new("pick")
                .one_of(true, [Arg::flag("--first"), Arg::option("--name").once()])
                .arg(Arg::word("rest").rest()),
        ],
    )
}

fn parse(words: &[&str]) -> Result<Matches, Exit> {
    parser().parse(words.iter().map(OsString::from))
}

fn error(words: &[&str]) -> String {
    let exit = parse(words).expect_err("refused");
    assert_eq!((exit.status, exit.output.as_str()), (2, ""));
    exit.error.lines().last().unwrap_or_default().to_owned()
}

#[test]
fn values_come_after_a_space_an_equal_sign_or_two_dashes() {
    let args = parse(&["--socket", "/run/s", "send", "--level=-7", "--no-color", "--", "a", "--b"]).unwrap();
    assert_eq!(args.word("command"), "send");
    assert_eq!(args.path("socket"), Some(Path::new("/run/s")));
    assert_eq!(args.int("level"), Some(-7));
    assert!(!args.flag("color"));
    assert_eq!(args.texts("files"), ["a", "--b"]);
    assert!(!args.is_set("label"));

    let args = parse(&["send", "a", "--only", "x", "--only=y"]).unwrap();
    assert_eq!((args.int("level"), args.texts("only")), (Some(3), vec!["x", "y"]));
}

#[test]
fn a_short_form_must_be_unique() {
    assert_eq!(parse(&["send", "a", "--lab", "x"]).unwrap().text("label"), Some("x"));
    assert!(
        error(&["send", "a", "--la", "x"]).contains("ambiguous option: --la could match --label, --late")
    );
}

#[test]
fn every_word_after_a_rest_argument_belongs_to_it() {
    let args = parse(&["pick", "--first", "run", "--name", "x"]).unwrap();
    assert_eq!(args.texts("rest"), ["run", "--name", "x"]);
    assert!(!args.is_set("name"));
}

#[test]
fn errors_name_the_argument_and_end_with_status_2() {
    for (words, expected) in [
        (&["send"][..], "tool send: error: the following arguments are required: files"),
        (&["send", "a", "--level", "x"], "tool send: error: argument --level: invalid int value: 'x'"),
        (&["send", "a", "--level"], "tool send: error: argument --level: expected one argument"),
        (&["send", "a", "--other"], "tool: error: unrecognized arguments: --other"),
        // The positional arguments of a command come in one row.
        (&["send", "a", "--level=1", "b"], "tool: error: unrecognized arguments: b"),
        (&["pick"], "tool pick: error: one of the arguments --first --name is required"),
        (
            &["pick", "--first", "--name", "x"],
            "tool pick: error: argument --name: not allowed with argument --first",
        ),
    ] {
        assert_eq!(error(words), expected, "{words:?}");
    }
    assert!(error(&["send", "a", "--late", "maybe"]).contains("argument --late: invalid choice: 'maybe'"));
    assert!(error(&["fly"]).contains("invalid choice: 'fly'"));
    assert!(error(&["pick", "--name", "x", "--name", "y"]).ends_with("give --name exactly once"));
    assert!(parse(&["send"]).unwrap_err().error.starts_with("usage: tool send "));
}

#[test]
fn help_goes_to_the_output_with_status_0() {
    let exit = parse(&["send", "--help"]).unwrap_err();
    assert_eq!((exit.status, exit.error.as_str()), (0, ""));
    assert!(exit.output.starts_with("usage: tool send [-h]"));
}

#[test]
fn whole_numbers_have_a_sign_spaces_and_single_underscores() {
    for (text, number) in [("7", 7), (" +1_000 ", 1000), ("-08", -8), ("99999999999999999999", i64::MAX)] {
        assert_eq!(whole(text, 10), Some(number), "{text:?}");
    }
    for text in ["", " ", "+", "1__0", "_1", "1_", "0x10", "1.0", "--1"] {
        assert_eq!(whole(text, 10), None, "{text:?}");
    }
}

#[cfg(unix)]
#[test]
fn a_path_can_have_bytes_that_are_no_text() {
    use std::os::unix::ffi::OsStrExt;
    let (_folder, path) = private_folder();
    let odd = path.join(OsStr::from_bytes(b"a\xff"));
    let parse = |words: Vec<OsString>| parser().parse(words);
    let args = parse(vec!["--socket".into(), odd.clone().into(), "send".into(), "x".into()]).unwrap();
    assert_eq!(args.path("socket"), Some(odd.as_path()));
    assert!(parse(vec!["send".into(), odd.into()]).is_err());
}

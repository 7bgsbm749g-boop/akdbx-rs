//! Commands as text: for a person to type, for a systemd unit and for the Windows task scheduler.

/// One word of a POSIX shell command: bare when it is plainly safe, else in single quotes.
pub fn quote(word: &str) -> String {
    let safe = |c: char| c.is_ascii_alphanumeric() || "_@%+=:,./-".contains(c);
    if !word.is_empty() && word.chars().all(safe) {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', r#"'"'"'"#))
    }
}

/// One PowerShell word: bare when it is plainly safe, else a single-quoted literal.
fn powershell_quote(word: &str) -> String {
    let safe = |c: char| c.is_ascii_alphanumeric() || "_-./:=\\".contains(c);
    if !word.is_empty() && word.chars().all(safe) {
        return word.to_owned();
    }
    let mut text = String::from("'");
    for c in word.chars() {
        text.push(c);
        // PowerShell also ends a literal at the typographic single quotes.
        if "'\u{2018}\u{2019}\u{201a}\u{201b}".contains(c) {
            text.push(c);
        }
    }
    text + "'"
}

fn joined<S: AsRef<str>>(words: &[S], quote: impl Fn(&str) -> String) -> String {
    words.iter().map(|word| quote(word.as_ref())).collect::<Vec<_>>().join(" ")
}

/// The command as a user types it: for `sh`, or for PowerShell with the call operator `&`.
pub fn command<S: AsRef<str>>(words: &[S], windows: bool) -> String {
    if windows { format!("& {}", joined(words, powershell_quote)) } else { joined(words, quote) }
}

/// The arguments of a Windows process as one text, which the C runtime splits into the same words again.
pub fn windows_arguments<S: AsRef<str>>(words: &[S]) -> String {
    joined(words, |word| {
        let quoted = word.is_empty() || word.contains([' ', '\t']);
        let mut text = String::from(if quoted { "\"" } else { "" });
        let mut slashes = 0;
        for c in word.chars() {
            match c {
                '\\' => slashes += 1,
                '"' => {
                    // Backslashes count as escapes only before a quotation mark.
                    text.push_str(&"\\".repeat(slashes + 1));
                    slashes = 0;
                }
                _ => slashes = 0,
            }
            text.push(c);
        }
        if quoted {
            text.push_str(&"\\".repeat(slashes));
            text.push('"');
        }
        text
    })
}

const LINE_BREAK: &str = "a path for the login service contains a line break";

fn single_line<'a>(text: &'a str, message: &'static str) -> Result<&'a str, &'static str> {
    if text.contains(['\0', '\r', '\n']) { Err(message) } else { Ok(text) }
}

/// Text inside quotation marks in a unit, without its specifiers.
fn unit_text(text: &str) -> String {
    text.replace('\\', "\\\\").replace('"', "\\\"").replace('%', "%%")
}

/// One argument of `ExecStart`, without systemd's specifier and variable expansion.
pub fn systemd_quote(word: &str) -> Result<String, &'static str> {
    Ok(format!("\"{}\"", unit_text(single_line(word, LINE_BREAK)?).replace('$', "$$")))
}

/// `ExecStart` with the prefix `@`: the program path as written, then `argv[0]` and the arguments. systemd expands
/// variables only in the second part, so `$` is `$$` there and stays as it is in the program path.
pub fn systemd_exec<S: AsRef<str>>(argv: &[S]) -> Result<String, &'static str> {
    let program = argv.first().map_or("", AsRef::as_ref);
    let mut text = format!("\"@{}\"", unit_text(single_line(program, LINE_BREAK)?));
    for word in argv {
        text.push(' ');
        text.push_str(&systemd_quote(word.as_ref())?);
    }
    Ok(text)
}

pub fn systemd_environment(name: &str, value: &str) -> Result<String, &'static str> {
    let value = single_line(value, "an environment value for the login service contains a line break")?;
    Ok(format!("Environment=\"{}\"", unit_text(&format!("{name}={value}"))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_commands_are_valid_powershell() {
        let argv = [
            r"C:\Users\O'Neil\bin\akdbx.exe",
            "--https=9443",
            r"C:\a b\v.kdbx",
            "it\u{2019}s",
            "$env:USERNAME",
            "a;b",
            "",
        ];
        assert_eq!(
            command(&argv, true),
            "& 'C:\\Users\\O''Neil\\bin\\akdbx.exe' --https=9443 'C:\\a b\\v.kdbx' 'it\u{2019}\u{2019}s' \
             '$env:USERNAME' 'a;b' ''"
        );
        assert_eq!(
            command(&["schtasks", "/Run", "/TN", "akdbx-broker"], true),
            "& schtasks /Run /TN akdbx-broker"
        );
    }

    #[test]
    fn shell_words_keep_their_meaning() {
        assert_eq!(command(&["a", "it's", "", "x y", "/p-1"], false), r#"a 'it'"'"'s' '' 'x y' /p-1"#);
    }

    #[test]
    fn windows_arguments_split_into_the_same_words() {
        let words = [r"C:\a b\", r#"say "x\""#, "", r"a\b", "t\tb", r#"\\""#];
        assert_eq!(
            windows_arguments(&words),
            "\"C:\\a b\\\\\" \"say \\\"x\\\\\\\"\" \"\" a\\b \"t\tb\" \\\\\\\\\\\""
        );
    }

    #[test]
    fn systemd_expands_nothing() {
        assert_eq!(systemd_quote("/a b/100%$HOME\"\\").unwrap(), r#""/a b/100%%$$HOME\"\\""#);
        assert!(systemd_quote("a\nb").is_err() && systemd_environment("A", "b\r").is_err());
        assert_eq!(systemd_exec(&["/p $x/100%", "a$b"]).unwrap(), r#""@/p $x/100%%" "/p $$x/100%%" "a$$b""#);
        assert_eq!(systemd_environment("D", ":0 $%\"").unwrap(), r#"Environment="D=:0 $%%\"""#);
    }
}

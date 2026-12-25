//! Names of local pipes, and the form of an account's security identifier (SID).

pub const PIPE_PREFIX: &str = r"\\.\pipe\";
/// The authenticator capture pipe has the name of the broker's request pipe and this suffix.
pub const CAPTURE_SUFFIX: &str = "-capture";
/// The SSH agent pipe has the name of the broker's request pipe and this suffix.
pub const AGENT_SUFFIX: &str = "-ssh";
/// The first word of a command line that runs without a console window, for the logon task.
pub const BACKGROUND: &str = "windows-background";
const MAX_NAME: usize = 160;

pub const BAD_PIPE: &str = r"Windows --socket must be a local \\.\pipe\akdbx-NAME pipe";
pub const BAD_CAPTURE: &str = "the broker RPC pipe name must not end with -capture";

/// The first word of the command line that runs the broker as a service.
pub const SERVICE_COMMAND: &str = "windows-service";

/// The pipe of the user's own broker in one logon session.
pub fn default_pipe(sid: &str, session: u32) -> String {
    format!("{PIPE_PREFIX}akdbx-{sid}-{session}")
}

fn is_name(value: &str, limit: usize) -> bool {
    value.strip_prefix(PIPE_PREFIX).and_then(|name| name.strip_prefix("akdbx-")).is_some_and(|name| {
        (1..=limit).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// A local akdbx pipe, and nothing else that a path can name.
pub fn pipe_name(value: &str) -> Result<&str, &'static str> {
    if is_name(value, MAX_NAME) { Ok(value) } else { Err(BAD_PIPE) }
}

/// A capture pipe: its suffix may follow any valid request pipe name.
pub fn capture_name(value: &str) -> Result<&str, &'static str> {
    if is_name(value, MAX_NAME + CAPTURE_SUFFIX.len()) { Ok(value) } else { Err(BAD_PIPE) }
}

/// The capture pipe of a broker. It is a separate endpoint, so a captured key never enters the agents' requests.
pub fn capture_pipe(broker: &str) -> Result<String, &'static str> {
    let name = pipe_name(broker)?;
    if name.ends_with(CAPTURE_SUFFIX) { Err(BAD_CAPTURE) } else { Ok(format!("{name}{CAPTURE_SUFFIX}")) }
}

/// The SSH agent pipe of a broker.
pub fn agent_pipe(broker: &str) -> Result<String, &'static str> {
    let name = format!("{}{AGENT_SUFFIX}", pipe_name(broker)?);
    pipe_name(&name)?;
    Ok(name)
}

/// The text of a local or domain account's SID: the only kind that a broker in its own account serves or runs as.
pub fn is_account_sid(value: &str) -> bool {
    value.strip_prefix("S-1-5-21-").is_some_and(|rest| {
        let parts: Vec<&str> = rest.split('-').collect();
        parts.len() == 4
            && parts
                .iter()
                .all(|part| (1..=10).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_digit()))
    })
}

/// Whether the numbers of an account's SID are written as Windows writes them. It reads other spellings of the same SID
/// too, but a comparison of texts needs one.
pub fn is_canonical_sid(value: &str) -> bool {
    value.split('-').skip(1).all(|part| part.parse::<u32>().is_ok_and(|number| number.to_string() == part))
}

/// Fold a file name as Win32 compares names: each character alone. A mapping that changes the length, such as
/// that of the German sharp s, does not apply, because NTFS maps one UTF-16 unit to one unit.
pub fn fold_name(name: &str) -> String {
    let fold = |c: char| {
        let mut upper = c.to_uppercase();
        match (upper.next(), upper.next()) {
            (Some(single), None) => single,
            _ => c,
        }
    };
    name.chars().map(fold).collect()
}

/// The length of a text in the units that the Windows limits count.
pub fn units(text: &str) -> usize {
    text.encode_utf16().count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_account_has_one_spelling() {
        assert!(is_canonical_sid("S-1-5-21-0-4294967295-3-1001"));
        for sid in ["S-1-5-21-01-2-3-1001", "S-1-5-21-1-4294967296-3-1001", "S-1-5-21--2-3-1001"] {
            assert!(!is_canonical_sid(sid), "{sid}");
        }
    }

    #[test]
    fn only_a_local_akdbx_pipe_is_a_name() {
        let own = default_pipe("S-1-5-21-1-2-3-1001", 2);
        assert_eq!(own, r"\\.\pipe\akdbx-S-1-5-21-1-2-3-1001-2");
        assert_eq!(pipe_name(&own), Ok(own.as_str()));
        for bad in [
            r"\\server\pipe\akdbx-test",
            r"\\.\pipe\other",
            r"C:\tmp\broker.sock",
            r"\\.\pipe\akdbx-a\b",
            r"\\.\pipe\akdbx-",
            "\\\\.\\pipe\\akdbx-a\n",
        ] {
            assert_eq!(pipe_name(bad), Err(BAD_PIPE), "{bad}");
        }
        let longest = format!(r"\\.\pipe\akdbx-{}", "a".repeat(160));
        assert!(pipe_name(&longest).is_ok() && pipe_name(&format!("{longest}a")).is_err());
        let capture = capture_pipe(&longest).unwrap();
        assert!(capture_name(&capture).is_ok() && pipe_name(&capture).is_err());
        assert_eq!(capture_pipe(r"\\.\pipe\akdbx-a-capture"), Err(BAD_CAPTURE));
        assert_eq!(agent_pipe(r"\\.\pipe\akdbx-a").unwrap(), r"\\.\pipe\akdbx-a-ssh");
        assert_eq!(agent_pipe(&longest), Err(BAD_PIPE));
    }

    #[test]
    fn only_an_account_has_an_account_sid() {
        assert!(is_account_sid("S-1-5-21-1-22-4294967295-1001"));
        for bad in [
            "S-1-5-18",
            "S-1-5-21-1-2-3",
            "S-1-5-21-1-2-3-4-5",
            "S-1-5-21-1-2-3-",
            "S-1-5-21-1-2-3-12345678901",
        ] {
            assert!(!is_account_sid(bad), "{bad}");
        }
    }

    #[test]
    fn a_name_folds_one_unit_to_one_unit() {
        assert_eq!(fold_name(".Vault.kdbx.akdbx-commit-ab.json"), ".VAULT.KDBX.AKDBX-COMMIT-AB.JSON");
        assert_eq!(fold_name("Écrin.kdbx"), fold_name("écrin.KDBX"));
        assert_eq!(fold_name("straße"), "STRAßE");
    }
}

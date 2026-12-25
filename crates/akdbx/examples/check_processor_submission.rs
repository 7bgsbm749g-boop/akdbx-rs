//! Check the signed change of the built-in card processor list for `tools/processor_submission.py`.
//!
//! Usage: `check_processor_submission BASE.json HEAD.json SUBMITTERS`. It prints the action, the origin and the
//! signer, or the reason of the refusal and ends with 1.

#[cfg(unix)]
fn main() -> std::process::ExitCode {
    use akdbx::json::json;
    use akdbx::processor_records::{check, ssh_verify};
    use std::process::ExitCode;

    let files: Vec<_> = std::env::args_os().skip(1).collect();
    let [base, head, submitters] = &files[..] else {
        eprintln!("usage: check_processor_submission BASE.json HEAD.json SUBMITTERS");
        return ExitCode::from(2);
    };
    let read = |file| std::fs::read_to_string(file).map_err(|error| error.to_string());
    let checked = (|| {
        let (base, head, submitters) = (read(base)?, read(head)?, read(submitters)?);
        check(&base, &head, &submitters, chrono::Utc::now(), &ssh_verify).map_err(|error| error.0.to_owned())
    })();
    match checked {
        Ok((submission, signer)) => {
            let (action, origin) = (&submission["action"], &submission["origin"]);
            println!("{}", json!({"action": action, "origin": origin, "signer": signer}));
            ExitCode::SUCCESS
        }
        Err(reason) => {
            eprintln!("submission refused: {reason}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(unix))]
fn main() {}

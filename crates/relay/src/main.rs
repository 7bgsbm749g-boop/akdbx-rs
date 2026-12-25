use std::process::ExitCode;

fn main() -> ExitCode {
    akdbx_relay::run(std::env::args_os().skip(1)).into()
}

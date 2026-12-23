fn main() {
    let words: Vec<_> = std::env::args_os().skip(1).collect();
    #[cfg(windows)]
    if let Some(status) = akdbx::windows::run_part(&words) {
        std::process::exit(status);
    }
    std::process::exit(akdbx::cli::main(words));
}

fn main() {
    std::process::exit(akdbx::cli::main(std::env::args_os().skip(1)));
}

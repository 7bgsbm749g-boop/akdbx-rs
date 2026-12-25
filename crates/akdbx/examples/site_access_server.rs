//! Run the site-access database server: `--db FILE [--listen HOST:PORT]`.

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(akdbx::site_access_server::main(&args));
}

//! Open a synthetic vault, write its XML to one file and a new encryption of it to another.
//! `tools/kdbx_interop.py` compares both with other KeePass implementations.

use akdbx_kdbx::Vault;
use std::{env, fs, process::exit};

fn main() {
    let arguments: Vec<String> = env::args().skip(1).collect();
    let [input, password, keyfile, xml, output] = &arguments[..] else {
        eprintln!("usage: resave INPUT PASSWORD KEYFILE|- XML OUTPUT");
        exit(2);
    };
    let keyfile = (keyfile != "-").then(|| fs::read(keyfile).expect("key file"));
    let mut vault = match Vault::open(&fs::read(input).expect("input"), Some(password), keyfile.as_deref()) {
        Ok(vault) => vault,
        Err(error) => {
            println!("{error:?}");
            exit(1);
        }
    };
    fs::write(xml, vault.doc().to_bytes()).expect("XML");
    fs::write(output, vault.save(false).expect("save")).expect("output");
}

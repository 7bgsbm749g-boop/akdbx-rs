//! Time one key derivation with a strong profile: Argon2d, 119 rounds, 64 MiB, 2 lanes.

use akdbx_kdbx::{Cipher, Kdf, Vault};
use std::time::Instant;

fn main() {
    let kdf = Kdf::Argon2 { id: false, iterations: 119, memory: 64 << 20, parallelism: 2, version: 0x13 };
    let mut vault = Vault::create(Some("synthetic"), None, Cipher::Aes256, kdf, 4).expect("vault");
    let start = Instant::now();
    vault.save(false).expect("save");
    println!("{:.2} s", start.elapsed().as_secs_f64());
}

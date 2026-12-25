//! Time key derivations with Argon2d: `kdf_time [ROUNDS] [MIB] [LANES]`, by default a strong profile.

use akdbx_kdbx::{Cipher, Kdf, Vault};
use std::time::Instant;

fn main() {
    let mut numbers = std::env::args().skip(1).map(|word| word.parse().expect("a number"));
    let mut next = |default| numbers.next().unwrap_or(default);
    let (iterations, memory, lanes) = (next(119), next(64) << 20, next(2));
    let parallelism = u32::try_from(lanes).expect("lanes");
    let kdf = Kdf::Argon2 { id: false, iterations, memory, parallelism, version: 0x13 };
    let mut vault = Vault::create(Some("synthetic"), None, Cipher::Aes256, kdf, 4).expect("vault");
    let file = vault.save().expect("save");
    let mut times: Vec<f64> = (0..5)
        .map(|_| {
            let start = Instant::now();
            Vault::open(&file, Some("synthetic"), None).expect("open");
            start.elapsed().as_secs_f64() * 1000.0
        })
        .collect();
    times.sort_by(f64::total_cmp);
    println!("{:.0} ms (fastest {:.0}, slowest {:.0})", times[2], times[0], times[4]);
}

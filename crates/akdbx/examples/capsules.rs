//! Print the capsule identities and record signatures of a synthetic vault, and save a copy with every capsule.
//! `tools/capsule_interop.py` compares them with another implementation.

use akdbx::json::{self, json};
use akdbx::{persistence, versions};
use std::{env, fs};

fn main() {
    let arguments: Vec<String> = env::args().skip(1).collect();
    let [input, password, output] = &arguments[..] else { panic!("usage: capsules INPUT PASSWORD OUTPUT") };
    let mut vault =
        persistence::open_encrypted(&fs::read(input).expect("input"), Some(password), None).expect("open");
    let ledger = versions::collect(&[&vault], true).expect("collect");
    let mut signatures = Vec::new();
    {
        let pool = versions::binary_pool(&vault).expect("pool");
        for entry in versions::active_entries(&vault) {
            for item in std::iter::once(entry).chain(entry.history(&vault)) {
                for ignore in [false, true] {
                    let signature =
                        versions::entry_signature(&vault, item, &pool, ignore).expect("signature");
                    signatures.push(String::from_utf8(signature).expect("text"));
                }
            }
        }
    }
    let capsules: Vec<_> =
        ledger.iter().map(|(key, data)| json!([key, String::from_utf8_lossy(data)])).collect();
    println!(
        "{}",
        json::compact(&json!({"capsules": capsules, "signatures": signatures,
        "live": versions::live_entries(&vault).len(), "active": versions::active_entries(&vault).len()}))
    );
    assert!(versions::ensure(&mut vault, &ledger).expect("ensure"));
    assert!(!versions::ensure(&mut vault, &ledger).expect("ensure again"));
    match persistence::serialize_encrypted(&mut vault) {
        Ok(data) => fs::write(output, data).expect("output"),
        Err(error) => eprint!("{error}"),
    }
}

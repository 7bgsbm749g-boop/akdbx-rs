//! Read JSON objects, one per line, and print how each attestation chain or device file reads.

use akdbx::android_attestation::{APPS, Rules, describe_with};
use akdbx::android_lifecycle::unit_name;
use akdbx::android_route::{Managed, load_devices};
use akdbx::json::{Value, json, spaced};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use std::io::{BufRead, stdin};

fn bytes(value: &Value) -> Vec<u8> {
    STANDARD.decode(value.as_str().expect("a text")).expect("Base64")
}

fn digest(value: &Value) -> [u8; 32] {
    bytes(value).try_into().expect("a digest")
}

fn attestation(request: &Value) -> Value {
    let chain: Vec<_> = request["chain"].as_array().expect("a chain").iter().map(bytes).collect();
    let root = digest(&request["root"]);
    let app = [(APPS[0].0, digest(&request["app"]))];
    let apps = (request["any_app"] != true).then_some(&app[..]);
    let rules = Rules { roots: &[root], apps, need_user: request["need_user"] == true };
    match describe_with(&chain, &bytes(&request["public"]), &bytes(&request["challenge"]), rules) {
        Ok(key) => key.to_json(),
        Err(refused) => json!(refused.to_string()),
    }
}

fn devices(path: &str) -> Value {
    match load_devices(Some(path.as_ref())) {
        Ok(devices) => devices
            .values()
            .map(|device| {
                let managed = device.managed.as_ref().map(Managed::to_json);
                json!([device.name, device.adb, device.port, device.serial, managed, unit_name(device)])
            })
            .collect(),
        Err(refused) => json!(refused.message()),
    }
}

fn main() {
    for line in stdin().lock().lines() {
        let request: Value = serde_json::from_str(&line.expect("a line")).expect("JSON");
        let answer = match request["devices"].as_str() {
            Some(path) => devices(path),
            None => attestation(&request),
        };
        println!("{}", spaced(&answer));
    }
}

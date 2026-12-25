//! Read JSON lists `[function, argument...]`, one per line, and print the answer of the browser extension's rules
//! and the passkey encodings as JSON. `tools/extension_interop.py` compares it with another implementation.

use akdbx::card_processor::CheckoutKind;
use akdbx::extension_route::facts::{self, Chain, Place};
use akdbx::extension_route::refusals::{EXTENSION_REASONS, ExtensionError, extension_reason};
use akdbx::extension_route::seal::{self, ChannelKeys};
use akdbx::extension_route::{built_version, pairing_code, version_status, versions};
use akdbx::json::{SecretObject, Value, json};
use akdbx::passkeys::{
    self, Assertion, CreateOptions, GetOptions, PasskeyError, Registration, describe, page_options,
    rp_id_valid,
};
use akdbx::quick_unlock::{b64u, unb64u};
use p256::SecretKey;
use p256::pkcs8::DecodePrivateKey;
use std::fmt::Display;
use std::io::{BufRead, stdin};

fn text(value: &Value) -> &str {
    value.as_str().expect("a text")
}

fn bytes(value: &Value) -> Vec<u8> {
    if value == "" { Vec::new() } else { unb64u(text(value), 1 << 20).expect("Base64url") }
}

fn key(value: &Value) -> SecretKey {
    SecretKey::from_pkcs8_pem(text(value)).expect("a P-256 key")
}

fn answer<T>(result: Result<T, ExtensionError>, show: impl FnOnce(T) -> Value) -> Value {
    match result {
        Ok(value) => json!({"ok": show(value)}),
        Err(ExtensionError::Failed) => json!("failed"),
        Err(_) => json!("refused"),
    }
}

fn passkey<T>(result: Result<T, PasskeyError>, show: impl FnOnce(T) -> Value) -> Value {
    match result {
        Ok(value) => json!({"ok": show(value)}),
        Err(PasskeyError::Refused(refusal)) => json!([refusal.name, refusal.reason]),
        Err(PasskeyError::Failed) => json!("failed"),
    }
}

/// The policies of a chain, as each caller asks for them.
fn policies(chain: &Chain, approved: &[String]) -> Value {
    let done = |()| json!(true);
    let kinds = [CheckoutKind::Card, CheckoutKind::Identity, CheckoutKind::Code];
    let reasons = kinds.map(|kind| facts::route_reason(kind, chain, approved));
    json!({
        "login": answer(facts::login_origin(chain), |origin| shown(&origin)),
        "card": answer(facts::card_route(chain, approved), done),
        "address": answer(facts::address_route(chain, approved), done),
        "identity": answer(facts::identity_route(chain), done),
        "reasons": reasons,
    })
}

fn shown(value: &impl Display) -> Value {
    json!(value.to_string())
}

fn encoded(items: &[Vec<u8>]) -> Vec<String> {
    items.iter().map(|item| b64u(item)).collect()
}

fn options(call: &[Value]) -> Value {
    let (kind, origin) = (text(&call[1]), facts::document_origin(text(&call[3])).expect("an origin"));
    let Some(options) = page_options(text(&call[2]), kind) else {
        return json!(["TypeError", "invalid request"]);
    };
    if kind == "get" {
        return passkey(
            GetOptions::parse(&options, &origin),
            |found| json!({"rp_id": found.rp_id, "challenge": b64u(&found.challenge), "allow": encoded(&found.allow)}),
        );
    }
    passkey(CreateOptions::parse(&options, &origin), |found| {
        json!({"rp_id": found.rp_id, "user_handle": found.user_handle, "username": found.username,
               "challenge": b64u(&found.challenge), "exclude": encoded(&found.exclude),
               "attachment": found.attachment.name(), "cred_props": found.cred_props})
    })
}

fn run(call: &[Value]) -> Value {
    match text(&call[0]) {
        "built" => json!([built_version(), *versions::EXTENSION_VERSION, *EXTENSION_REASONS]),
        "version" => {
            let version = call[1].as_str();
            let valid = version.is_none_or(versions::valid_extension_version);
            json!(valid.then(|| {
                let parts = version.and_then(versions::version_parts);
                json!([version_status(version, call[2] == true).name(), parts])
            }))
        }
        "reason" => json!([extension_reason(text(&call[1])), describe(text(&call[1]))]),
        "public key" => json!(seal::public_key(text(&call[1])).is_some()),
        "pairing" => json!(pairing_code(&bytes(&call[1]))),
        "chain" => {
            let message = call[1].as_object().expect("an object");
            let approved: Vec<String> = serde_json::from_value(call[3].clone()).expect("origins");
            answer(facts::facts(&Place::of(message), call[2] == true), |found| {
                json!([found.tab_id, found.document_id, found.chain.value, policies(&found.chain, &approved)])
            })
        }
        "owner" => json!(facts::owner_on_site(text(&call[1]), text(&call[2]))),
        // Seal a message of the broker, and open one of the extension.
        "channel" => {
            let (point, raw) = seal::public_key(text(&call[2])).expect("a public key");
            let keys = ChannelKeys::with_key(&key(&call[1]), &point, &raw, call[3].as_str());
            let sealed = keys.seal(SecretObject::of(&call[4]), &call[5], text(&call[6]));
            json!([sealed, keys.open(Some(&call[7]), text(&call[8]))])
        }
        "rp" => {
            let origin = facts::document_origin(text(&call[2])).expect("an origin");
            json!(rp_id_valid(text(&call[1]), &origin))
        }
        "options" => options(call),
        "register" => {
            let challenge = bytes(&call[3]);
            let registration = Registration {
                rp_id: text(&call[1]),
                origin: text(&call[2]),
                challenge: &challenge,
                attachment: text(&call[4]),
                cred_props: call[5] == true,
                backed_up: call[6] == true,
            };
            let made = registration.with_key(&key(&call[7]), &bytes(&call[8]));
            json!([made.response, made.credential_id, *made.private_key_pem])
        }
        "sign" => {
            let challenge = bytes(&call[3]);
            let assertion = Assertion {
                rp_id: text(&call[1]),
                origin: text(&call[2]),
                challenge: &challenge,
                credential_id: text(&call[4]),
                private_key_pem: text(&call[5]),
                user_handle: text(&call[6]),
                backup_eligible: call[7] == true,
                backed_up: call[8] == true,
                client_hash: call[9].as_str().map(|hash| {
                    unb64u(hash, 32).and_then(|hash| hash.try_into().ok()).expect("a hash of 32 bytes")
                }),
            };
            passkey(assertion.sign(), |response| response)
        }
        "capabilities" => passkeys::capabilities(),
        name => panic!("no function {name}"),
    }
}

fn main() {
    for line in stdin().lock().lines() {
        let call: Vec<Value> = serde_json::from_str(&line.expect("a line")).expect("a list");
        println!("{}", akdbx::json::compact(&run(&call)));
    }
}

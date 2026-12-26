//! What a phone cannot cause with its requests.

use super::*;
use crate::broker::Settings;

fn pairing(device: &str) -> Pairing {
    Pairing {
        device: device.to_owned(),
        until: f64::MAX,
        passwords: true,
        register: true,
        sites: Vec::new(),
        groups: Vec::new(),
        shown: String::new(),
        is_remote: false,
    }
}

fn grant(device: &str) -> Arc<Grant> {
    let key = Zeroizing::new([0; 32]);
    let pairing = pairing(device);
    Arc::new(Grant { pairing, groups: Vec::new(), key, state: Mutex::default(), remote: None })
}

#[test]
fn a_short_code_of_two_phones_names_none() {
    let device = "0123456789abcdef".repeat(2);
    let short = code::short_code(&device).unwrap();
    let mut phones = Phones::default();
    assert_eq!(phones.resolve(&short, 0.0), Err(UNKNOWN_CODE));
    // One phone can be in every table.
    phones.announced.insert(device.clone(), 1.0);
    phones.grants.insert(device.clone(), grant(&device));
    phones.pending.insert("token".to_owned(), pairing(&device));
    assert_eq!(phones.resolve(&short, 0.0), Ok(device.clone()));
    phones.announced.insert(format!("{}{}", &device[..10], "0".repeat(22)), 1.0);
    assert_eq!(phones.resolve(&short, 0.0), Err(SHARED_CODE));
    assert_eq!(phones.resolve(&short, 1.0), Ok(device));
}

/// A lock stops the use of the vault before it removes the grants.
#[test]
fn a_grant_that_a_lock_did_not_remove_yet_is_over() {
    let broker = Broker::start(Settings::default()).unwrap();
    let device = "ab".repeat(16);
    broker.mobile.phones.lock().grants.insert(device.clone(), grant(&device));
    let ask = |request: Value| broker.dispatch(request.as_object().unwrap(), None);
    let status = ask(json!({"action": "android-pairing-status", "device": device}));
    assert_eq!(status["paired"], false);
    let wait = ask(json!({"action": "subscribe-pairing", "code": device, "notification_protocol": 1,
                          "webhook_url": "https://127.0.0.1:1/"}));
    assert_eq!(wait["state"], "subscribed");
}

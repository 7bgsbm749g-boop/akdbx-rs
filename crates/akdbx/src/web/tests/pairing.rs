//! The page that pairs a browser extension, and the credential check that all pairing pages share.

use super::*;
use crate::extension_route::built_version;
use crate::extension_route::tests::{As, Browser};
use crate::hardware_key::NO_KEY;
use crate::page_results::{REQUEST_HEADER, RESULT_HEADER};
use crate::unlock_keys::{UnlockKeys, key_material};
use std::thread;

const RIGHT: [(&str, &str); 2] = [("password", MASTER), ("confirmed", "yes")];
const WRONG: [(&str, &str); 2] = [("password", "wrong guess"), ("confirmed", "yes")];
const RESPONSE: [u8; 20] = [5; 20];

fn with_extension(setup: Setup<'_>) -> Lab {
    Lab::with(Setup { extension: true, ..setup })
}

fn lab(is_open: bool) -> Lab {
    with_extension(Setup { is_open, ..Setup::default() })
}

/// A locked broker and an opener with its own result.
fn opened_by(
    opener: impl Fn(Option<&str>, Option<&UnlockKeys>) -> Result<OpenVault, OpenError> + Send + Sync + 'static,
) -> Lab {
    let opener = move |_: &Path, password: Option<&str>, _: Option<&Path>, keys: Option<&UnlockKeys>| {
        opener(password, keys)
    };
    let parts = Parts { opener: Box::new(opener), hardware_key: Box::new(|| true), ..Setup::default().parts };
    with_extension(Setup { is_open: false, parts, ..Setup::default() })
}

fn attach(lab: &Lab) -> Browser {
    let how = As { browser: "chrome", version: Some(built_version()), stale: false, paired: false };
    Browser::attach(&lab.broker.extension, how, &[])
}

fn pairing(lab: &Lab) -> Value {
    lab.ask(json!({"action": "ping"}))["extension_pairing"][0].clone()
}

/// The path of the pairing page of an attached extension.
#[track_caller]
fn page_of(lab: &Lab) -> String {
    let info = pairing(lab);
    local(info["url"].as_str().unwrap_or_else(|| panic!("no page: {info}")))
}

fn is_paired(lab: &Lab) -> bool {
    lab.ask(json!({"action": "ping"}))["extension_paired"] == true
}

#[test]
fn the_master_password_pairs_the_extension_that_shows_the_code() {
    for is_open in [false, true] {
        let lab = lab(is_open);
        let _browser = attach(&lab);
        let (path, code) = (page_of(&lab), pairing(&lab)["code"].as_str().unwrap().to_owned());
        let page = lab.get(&path);
        check_page(&page);
        let shown = format!("<p class=\"pairing-code\">{code}</p>");
        let parts = [
            "<title>AKDBX: Pair the browser extension</title>",
            "<h1 id=\"portal-title\">Pair the browser extension</h1>",
            "<form data-unlock-form data-wait-text=\"Pairing the extension. Please wait.\"",
            "<button type=\"submit\" class=\"portal-submit\" data-idle-label=\"Pair the extension\" \
             data-busy-label=\"Pairing the extension…\"><span class=\"button-label\">Pair the extension</span>\
             <span class=\"portal-progress\" role=\"progressbar\" aria-label=\"Pairing the extension\" hidden>\
             </span></button>",
            "class=\"portal-broker\"",
            &shown,
        ];
        page.check(200, &parts);
        assert_eq!(page.has("The vault is locked: this also unlocks it."), !is_open);
        let wrong = lab.post(&path, &WRONG);
        wrong.check(401, &["The master password is not correct.", "role=\"alert\""]);
        assert!(!wrong.has("wrong guess") && !is_paired(&lab) && lab.broker.locked() != is_open);
        let headers = [("Tailscale-User-Login", LOGIN), ("Content-Type", FORM)];
        lab.send("POST", &path, &headers, encode(&RIGHT).as_bytes()).check(400, &["Request rejected."]);
        let done = lab.post(&path, &RIGHT);
        check_page(&done);
        done.check(
            200,
            &[
                "<h1 id=\"portal-title\">Successfully paired</h1>",
                "The extension stays paired until the browser or the broker restarts. You may close this page.",
            ],
        );
        assert!(!done.sheet().contains("Pair the browser extension") && !done.sheet().contains(MASTER));
        assert!(is_paired(&lab) && !lab.broker.locked());
        lab.get(&path).check(404, &[]);
    }
}

#[test]
fn a_page_that_is_over_explains_how_to_get_a_new_one() {
    let lab = lab(true);
    let _browser = attach(&lab);
    let path = page_of(&lab);
    let expired = ["Open the pairing page", "one hour"];
    let page = lab.get("/extension/pair?token=expired");
    page.check(404, &expired);
    assert!(!page.has("class=\"portal-broker\""), "only a valid link names the broker");
    lab.send("GET", &path, &[], b"").check(404, &expired);
    lab.wait(3600.0);
    lab.get(&path).check(404, &expired);
    lab.post(&path, &RIGHT).check(404, &expired);
    assert!(!is_paired(&lab));
}

#[test]
fn failures_share_the_three_attempts_of_the_unlock_link() {
    for is_open in [false, true] {
        let lab = lab(is_open);
        let _browser = attach(&lab);
        let path = page_of(&lab);
        assert_eq!([(); 3].map(|()| lab.post(&path, &WRONG).status), [401, 401, 403]);
        assert!(lab.broker.unlock_blocked());
        // The block ended the page, so the right password is too late.
        lab.post(&path, &RIGHT).check(404, &[]);
        // A code shown while the link is blocked has no page, and its token tries no password.
        assert_eq!(pairing(&lab).get("url"), None);
        assert!(!is_paired(&lab) && lab.broker.locked() != is_open);
    }
}

#[test]
fn a_page_from_before_a_block_gets_no_attempts_of_the_new_link() {
    for is_open in [false, true] {
        let lab = lab(is_open);
        let _browser = attach(&lab);
        let path = page_of(&lab);
        let link = lab.broker.link().unwrap();
        for _ in 0..3 {
            link.record_failure(&lab.broker, link.reserve_attempt().unwrap());
        }
        assert_eq!(lab.ask(json!({"action": "new-unlock-link", "user_confirmed": true}))["ok"], true);
        lab.post(&path, &RIGHT).check(404, &[]);
        assert!(!is_paired(&lab) && lab.broker.locked() != is_open && lab.remaining() == 3);
    }
}

#[test]
fn a_page_that_ends_while_its_form_waits_tries_no_password() {
    let lab = opened_by(|_, _| panic!("the vault file was opened"));
    let _browser = attach(&lab);
    let path = page_of(&lab);
    let link = lab.broker.link().unwrap();
    let answer = thread::scope(|scope| {
        let unlocks = link.lock_unlocks();
        let post = scope.spawn(|| lab.post(&path, &RIGHT));
        // The form counts as an attempt before it waits: then no more than two others get a place.
        let mut held = Vec::new();
        while held.len() != 2 {
            held.drain(..).for_each(|attempt| link.cancel_attempt(attempt));
            thread::sleep(Duration::from_millis(5));
            held.extend(std::iter::from_fn(|| link.reserve_attempt()));
        }
        held.into_iter().for_each(|attempt| link.cancel_attempt(attempt));
        lab.broker.extension.revoke_pairings();
        drop(unlocks);
        post.join().unwrap()
    });
    answer.check(404, &["Click the akdbx extension button again for a new link."]);
    assert!(lab.broker.locked() && lab.remaining() == 3);
}

#[test]
fn a_malformed_form_and_an_error_of_the_store_use_no_attempt() {
    let lab = opened_by(|_, _| Err(io::Error::other("synthetic disk error").into()));
    let _browser = attach(&lab);
    let path = page_of(&lab);
    for body in [
        "password=&confirmed=yes",
        "confirmed=yes",
        "password=x",
        "password=x&confirmed=no",
        "password",
        "password=wrong%zz&confirmed=yes",
        "password=wrong%&confirmed=yes",
        "password=wrong%4&confirmed=yes",
    ] {
        lab.post_raw(&path, FORM, body.as_bytes()).check(400, &["Request rejected."]);
    }
    for _ in 0..4 {
        let page = lab.post(&path, &RIGHT);
        page.check(503, &["Could not open the vault."]);
        assert!(!page.has("synthetic"));
    }
    assert!(lab.remaining() == 3 && !lab.broker.unlock_blocked() && lab.broker.locked());
}

#[test]
fn a_locked_vault_opens_with_an_uploaded_key_file_and_no_password() {
    let key = b"synthetic key";
    let setup = Setup { is_open: false, password: None, keyfile: Some(key), ..Setup::default() };
    let lab = with_extension(setup);
    let _browser = attach(&lab);
    let path = page_of(&lab);
    lab.get(&path).check(200, &["name=\"keyfile\" type=\"file\"", "enctype=\"multipart/form-data\""]);
    let (kind, body) = multipart(&[("password", b""), ("confirmed", b"yes"), ("keyfile", key)]);
    lab.post_raw(&path, &kind, &body).check(200, &["Successfully paired"]);
    assert!(!lab.broker.locked() && is_paired(&lab));
}

#[test]
fn an_answer_that_the_hardware_key_did_not_give_uses_no_attempt() {
    let lab = opened_by(|_, keys| {
        Err(match keys.map(|keys| (keys.broker_key, keys.challenge.as_deref())) {
            Some((true, _)) => NO_KEY.into(),
            Some((_, Some([0, ..]))) => OpenError::ChallengeChanged,
            _ => OpenError::Credentials,
        })
    });
    let _browser = attach(&lab);
    let path = page_of(&lab);
    let response = "05".repeat(20);
    let answer = |challenge| {
        let more = [("hardware", "on"), ("challenge", challenge), ("response", &response)];
        lab.post(&path, &[&RIGHT[..], &more].concat())
    };
    let open = "<details class=\"unlock-keys\" open>";
    answer("00ff").check(409, &["did not count", open]);
    lab.post(&path, &[&RIGHT[..], &[("hardware", "on")]].concat())
        .check(409, &["No hardware key was found on", open]);
    assert_eq!(lab.remaining(), 3);
    answer("ff00").check(401, &["Check the master password, key file and hardware key.", open]);
    assert!(lab.remaining() == 2 && lab.broker.locked());
}

#[test]
fn the_own_keys_of_an_open_vault_without_a_password_decide() {
    let key = b"synthetic key";
    let parts = Parts {
        opener: Box::new(|_, _, _, _| panic!("the vault file was opened")),
        ..Setup::default().parts
    };
    let lab = with_extension(Setup { is_open: false, parts, ..Setup::default() });
    let material = key_material(Some(key), None).unwrap().unwrap();
    let kdf = Kdf::Aes { rounds: 1 };
    let vault = Vault::create(None, Some(&material), Cipher::Aes256, kdf, 4).unwrap();
    assert!(lab.broker.unlock(OpenVault { vault: vault.into(), store: None }));
    let _browser = attach(&lab);
    let (path, held, link) = (page_of(&lab), lab.broker.vault().unwrap(), lab.link());
    let page = lab.get(&path);
    page.check(200, &["name=\"keyfile\" type=\"file\""]);
    assert!(!page.has("name=\"hardware\""), "this key derivation has no challenge");
    let post = |file: &[u8]| {
        let (kind, body) = multipart(&[("password", b""), ("confirmed", b"yes"), ("keyfile", file)]);
        lab.post_raw(&path, &kind, &body)
    };
    post(b"other key").check(401, &["Check the master password, key file and hardware key."]);
    assert_eq!(lab.remaining(), 2);
    post(key).check(200, &["Successfully paired"]);
    // The vault and the unlock link stay as they are.
    assert!(Arc::ptr_eq(&held, &lab.broker.vault().unwrap()) && lab.link() == link && lab.remaining() == 2);
}

#[test]
fn the_page_of_an_open_vault_asks_for_the_answer_to_its_own_challenge() {
    let parts = Parts { hardware_key: Box::new(|| true), ..Setup::default().parts };
    let lab = with_extension(Setup { is_open: false, parts, ..Setup::default() });
    let material = key_material(None, Some(&RESPONSE)).unwrap().unwrap();
    let kdf = Kdf::Argon2 { id: false, iterations: 1, memory: 1 << 16, parallelism: 1, version: 0x13 };
    let mut made = Vault::create(None, Some(&material), Cipher::Aes256, kdf, 4).unwrap();
    let vault = Vault::open(&made.save(false).unwrap(), None, Some(&material)).unwrap();
    let challenge: String = vault.challenge().unwrap().iter().map(|byte| format!("{byte:02x}")).collect();
    assert!(lab.broker.unlock(OpenVault { vault: vault.into(), store: None }));
    let _browser = attach(&lab);
    let path = page_of(&lab);
    assert_eq!(lab.get(&path).attribute("data-hardware-challenge"), challenge);
    let response = "05".repeat(20);
    let (kind, body) = multipart(&[
        ("password", b""),
        ("confirmed", b"yes"),
        ("hardware", b"on"),
        ("challenge", challenge.as_bytes()),
        ("response", response.as_bytes()),
    ]);
    lab.post_raw(&path, &kind, &body).check(200, &["Successfully paired"]);
}

#[test]
fn a_page_whose_connection_closed_gets_its_result() {
    let lab = lab(true);
    let _browser = attach(&lab);
    let path = page_of(&lab);
    let id = "7".repeat(32);
    let headers = [
        ("Tailscale-User-Login", LOGIN),
        ("Origin", BASE),
        ("Content-Type", FORM),
        (REQUEST_HEADER, id.as_str()),
    ];
    let mut cut = Wire::new(message("POST", &path, &headers, encode(&RIGHT).as_bytes()));
    cut.is_cut = true;
    assert_eq!(lab.serve(cut), None);
    assert!(is_paired(&lab));
    let reply = lab.send("GET", &path, &[("Tailscale-User-Login", LOGIN), (RESULT_HEADER, &id)], b"");
    reply.check(200, &["Successfully paired"]);
    assert_eq!(reply.header(RESULT_HEADER), Some("done"));
}

#[test]
fn several_components_share_the_pages() {
    let (_folder, folder) = private_folder();
    let store = IdentityStore::new(&folder.join("identity"), "identity.json").unwrap();
    let lab = lab(true);
    let _browser = attach(&lab);
    let token = token_of(&page_of(&lab)).to_owned();
    let routes = &lab.pages.0.parts.routes;
    assert!(routes.serves("/extension/pair") && !routes.serves("/android/pair"));
    assert!(routes.issued("/extension/pair", &token));
    assert!(!routes.issued("/extension/pair", "other") && !routes.issued("/approver", &token));
    assert!(routes.identity().is_none());
    lab.broker.set_identity(store.announce(BASE).unwrap());
    assert_eq!(lab.get("/.well-known/akdbx-identity").status, 200);
}

#[test]
fn the_vault_credentials_open_the_setup_of_the_approval_passkey() {
    let lab = Lab::new();
    let (_, path) = lab.stage(json!({"action": "approver-enroll"}));
    let page = lab.get(&path);
    check_page(&page);
    page.check(200, &["Fill approval passkey", "Continue only if you asked to ", "Continue</span>"]);
    lab.post(&path, &WRONG).check(401, &["The master password is not correct."]);
    lab.post(&path, &RIGHT).check(200, &["data-token=\""]);
    lab.get(&path).check(404, &["<code>akdbx approver enroll</code>"]);
}

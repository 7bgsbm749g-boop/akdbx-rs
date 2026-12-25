use super::*;
use crate::testing::Bench;
use akdbx_kdbx::NewEntry;
use base64::Engine as _;

pub const PASSPHRASE: &str = "synthetic-passphrase";
pub const ED25519: &[u8] = include_bytes!("test_keys/ed25519_encrypted");
pub const P256: &[u8] = include_bytes!("test_keys/p256_encrypted.pem");
pub const RSA: &[u8] = include_bytes!("test_keys/rsa.pem");
const RSA_WEAK: &[u8] = include_bytes!("test_keys/rsa_weak.pem");
/// What `ssh-keygen` shows for the P-256, the RSA and the Ed25519 key.
const PUBLIC_KEYS: &str = include_str!("test_keys/public_keys");

fn line(number: usize) -> &'static str {
    PUBLIC_KEYS.lines().nth(number).unwrap()
}

pub fn new_key() -> (PrivateKey, Zeroizing<String>) {
    generate_key(KeyType::Ed25519).unwrap()
}

/// Settings as other programs write them: `allow confirm lifetime` as flags, and the optional open flag.
fn settings_text(name: &str, changes: &[(&str, &str)]) -> String {
    let mut text = format!(
        "<EntrySettings><AllowUseOfSshKey>true</AllowUseOfSshKey>\
         <UseConfirmConstraintWhenAdding>false</UseConfirmConstraintWhenAdding>\
         <UseLifetimeConstraintWhenAdding>false</UseLifetimeConstraintWhenAdding>\
         <Location><SelectedType>attachment</SelectedType><AttachmentName>{name}</AttachmentName></Location>\
         </EntrySettings>"
    );
    for (old, new) in changes {
        assert!(text.contains(old));
        text = text.replace(old, new);
    }
    text
}

pub fn add_key(
    vault: &mut Vault,
    title: &str,
    file: &[u8],
    password: &str,
    changes: &[(&str, &str)],
) -> Entry {
    let root = vault.root_group().unwrap();
    let group = vault.groups().into_iter().find(|group| group.name(vault) == Some("SSH"));
    let group = group.unwrap_or_else(|| vault.add_group(root, "SSH"));
    let entry = vault.add_entry(group, NewEntry { title, username: "git", password, ..Default::default() });
    let number = vault.push_inner_binary(file);
    entry.add_attachment(vault, number, "id");
    let number = vault.push_inner_binary(settings_text("id", changes).as_bytes());
    entry.add_attachment(vault, number, SETTINGS_NAME);
    entry
}

/// A vault with usable and with refused keys.
pub fn vault_with_keys(vault: &mut Vault) {
    let add = |vault: &mut Vault, title: &str, changes: &[(&str, &str)]| {
        add_key(vault, title, new_key().1.as_bytes(), "", changes)
    };
    add_key(vault, "Ed25519 encrypted", ED25519, PASSPHRASE, &[]);
    add_key(vault, "ECDSA PEM", P256, PASSPHRASE, &[]);
    add_key(vault, "RSA plain", RSA, "", &[]);
    add_key(vault, "RSA weak", RSA_WEAK, "", &[]);
    add(vault, "Agent off", &[("SshKey>true", "SshKey>false")]);
    add(vault, "Confirm", &[("UseConfirmConstraintWhenAdding>false", "UseConfirmConstraintWhenAdding>true")]);
    add_key(vault, "Wrong password", ED25519, "nope", &[]);
    add(vault, "External file", &[(">attachment<", ">file<")]);
    add(
        vault,
        "Lifetime",
        &[("UseLifetimeConstraintWhenAdding>false", "UseLifetimeConstraintWhenAdding>true")],
    );
    add(vault, "Manual", &[("<Location>", "<AddAtDatabaseOpen>false</AddAtDatabaseOpen><Location>")]);
    add(vault, "Missing", &[("<AttachmentName>id", "<AttachmentName>other")]);
    let repeated = add(vault, "Repeated", &[]);
    repeated.add_attachment(vault, 0, "id");
    // A deleted key stays in the recycle bin with its settings.
    let deleted = add(vault, "Deleted", &[]);
    let bin = vault.recycle_bin_or_create().unwrap();
    deleted.move_to(vault, bin);
    let root = vault.root_group().unwrap();
    vault.add_entry(root, NewEntry { title: "Not a key", password: "synthetic-login", ..Default::default() });
}

fn listed(test: &Bench) -> Vec<Value> {
    let answer = test.ask(json!({"action": "ssh-list"}));
    assert_eq!(answer["ok"], true);
    answer["keys"].as_array().unwrap().clone()
}

fn generate(test: &Bench, changes: Value) -> Value {
    let mut request = json!({"action": "ssh-generate", "ssh_key_protocol": 1, "title": "K", "group": "SSH",
                             "key_type": "ed25519"});
    request.as_object_mut().unwrap().extend(changes.as_object().unwrap().clone());
    test.ask(request)
}

#[test]
fn the_list_has_public_data_and_reasons_only() {
    let test = Bench::with(vault_with_keys);
    let keys = listed(&test);
    let reasons: Vec<(&str, &str)> = keys
        .iter()
        .map(|key| (key["title"].as_str().unwrap(), key["reason"].as_str().unwrap_or("")))
        .collect();
    assert_eq!(
        reasons,
        [
            ("Ed25519 encrypted", ""),
            ("ECDSA PEM", ""),
            ("RSA plain", ""),
            ("RSA weak", "RSA keys shorter than 2048 bits are refused"),
            ("Agent off", "agent use is off in the KeeAgent settings"),
            ("Confirm", "the key asks for a confirmation on each use, which the broker cannot show"),
            ("Wrong password", "private key could not be opened with the entry password"),
            ("External file", "key file outside the vault; only attachments are used"),
            ("Lifetime", "the key has a lifetime limit in the agent, which the broker does not enforce"),
            (
                "Manual",
                "the key is added to the agent only by hand; turn on \"Add key to agent when database is opened\" \
                 to use it through akdbx"
            ),
            ("Missing", "private key attachment is missing or repeated"),
            ("Repeated", "private key attachment is missing or repeated"),
        ]
    );
    for (key, line) in keys.iter().zip([line(2), line(0), line(1)]) {
        assert_eq!(key["public_key"], line);
        assert_eq!(key["agent"], true);
        assert!(line.starts_with(key["type"].as_str().unwrap()));
    }
    assert_eq!(
        keys[3],
        json!({"title": "RSA weak", "group": "SSH", "attachment": "id", "agent": false,
               "reason": "RSA keys shorter than 2048 bits are refused"})
    );
    // A key that can be read is shown also when the agent does not use it.
    assert!(keys[4]["agent"] == false && keys[4]["fingerprint"].as_str().unwrap().starts_with("SHA256:"));
    let text = json!(keys).to_string();
    assert!(!text.contains(PASSPHRASE) && !text.contains("PRIVATE") && !text.contains("synthetic-login"));
    assert_eq!(
        test.ask(json!({"action": "ssh-list", "extra": 1})),
        json!({"ok": false, "error": "ssh-list takes no arguments"})
    );
}

#[test]
fn a_ping_names_the_protocols() {
    let test = Bench::with(|_| {});
    let answer = test.ask(json!({"action": "ping"}));
    assert_eq!(answer["ssh_key_protocol"], 1);
    assert_eq!(answer["ssh_key_types"], json!(["ed25519", "ecdsa-p256", "rsa-4096"]));
    assert_eq!((&answer["ssh_agent_protocol"], &answer["ssh_agent"]), (&json!(1), &json!(false)));
    assert!(answer.get("ssh_auth_sock").is_none());
    test.broker.ssh.set_agent_endpoint(Some("/run/synthetic/agent".into()));
    let answer = test.ask(json!({"action": "ping"}));
    assert_eq!(
        (&answer["ssh_agent"], &answer["ssh_auth_sock"]),
        (&json!(true), &json!("/run/synthetic/agent"))
    );
}

#[test]
fn a_document_type_a_bad_flag_and_a_large_file_are_no_settings() {
    let refused = |data: &[u8]| parse_settings(data).unwrap_err();
    let invalid = SshKeyError::Refused("KeeAgent settings are invalid");
    let bomb = "<?xml version=\"1.0\"?><!DOCTYPE x [<!ENTITY a \"aaaa\">]><EntrySettings>\
                <AllowUseOfSshKey>&a;</AllowUseOfSshKey></EntrySettings>";
    assert_eq!(refused(bomb.as_bytes()), invalid);
    assert_eq!(refused(b"<Other/>"), invalid);
    assert_eq!(refused(settings_text("id", &[(">true<", ">yes<")]).as_bytes()), invalid);
    let size = SshKeyError::Refused("KeeAgent settings are missing or too large");
    assert_eq!(refused(&[b'x'; MAX_SETTINGS_BYTES + 1]), size);
    assert_eq!(refused(b""), size);
}

#[test]
fn the_settings_of_a_new_key_read_back() {
    let file = settings_file("id_<&>");
    assert!(file.starts_with(&[0xff, 0xfe]));
    let expected = Settings {
        allow: true,
        confirm: false,
        destination: false,
        lifetime: false,
        at_open: true,
        location: "attachment".into(),
        attachment: "id_<&>".into(),
    };
    assert_eq!(parse_settings(&file), Ok(expected));
}

#[test]
fn a_new_key_is_saved_as_a_keeagent_entry_and_only_its_public_part_leaves() {
    let test = Bench::with(|vault| _ = add_key(vault, "Old", new_key().1.as_bytes(), "", &[]));
    for kind in [KeyType::Ed25519, KeyType::EcdsaP256] {
        let request = json!({"title": kind.name(), "username": "git", "key_type": kind.name()});
        let answer = generate(&test, request.clone());
        assert_eq!(answer["state"], "saved", "{answer}");
        assert!(!answer.to_string().contains("PRIVATE"));
        let vault = test.saved();
        let entry =
            vault.entries().into_iter().find(|entry| entry.title(&vault) == Some(kind.name())).unwrap();
        assert_eq!((entry.username(&vault), entry.password(&vault)), (Some("git"), None));
        let pool = binary_pool(&vault).unwrap();
        let files = attachments(&vault, entry, &pool);
        assert_eq!(files.len(), 2);
        let key = load_private_key(files[kind.attachment()], None).unwrap();
        assert_eq!(answer["public_key"], key.public_line());
        assert_eq!(answer["fingerprint"], fingerprint(&key.blob()));
        // The agent offers the key at once.
        let offered = test.broker.ssh.identities(&test.broker).unwrap();
        assert!(offered.contains(&(key.blob(), kind.name().to_owned())));
        assert_eq!(
            generate(&test, request)["error"],
            "an entry with this title already exists in that group"
        );
    }
}

#[test]
fn a_request_for_a_new_key_is_checked() {
    let test = Bench::with(|vault| _ = add_key(vault, "Old", new_key().1.as_bytes(), "", &[]));
    let arguments = "ssh-generate takes title, group, key_type, optional username and protocol 1";
    for (changes, error) in [
        (json!({"key_type": "dsa"}), "key_type must be ed25519, ecdsa-p256, rsa-4096"),
        (json!({"ssh_key_protocol": 2}), arguments),
        (json!({"private_key": "x"}), arguments),
        (json!({"title": " K"}), "invalid title"),
        (json!({"title": ""}), "invalid title"),
        (json!({"title": "x".repeat(257)}), "invalid title"),
        (json!({"title": "a\u{2028}b"}), "invalid title"),
        (json!({"username": null}), "invalid group or username"),
        (json!({"group": "Missing"}), "destination group is missing or ambiguous"),
    ] {
        assert_eq!(generate(&test, changes), json!({"ok": false, "error": error}));
    }
    test.broker.writes.set_public_base(None);
    let error = generate(&test, json!({}))["error"].clone();
    assert!(error.as_str().unwrap().starts_with("private writes unavailable"));
}

#[test]
fn no_key_is_made_that_the_list_would_not_show() {
    let (_, file) = new_key();
    let fill = |vault: &mut Vault| {
        for number in 0..MAX_KEYS {
            add_key(vault, &format!("Key {number}"), file.as_bytes(), "", &[]);
        }
    };
    let test = Bench::with(fill);
    // Entries with one key are all listed, and the agent offers the key once.
    assert_eq!(listed(&test).len(), MAX_KEYS);
    assert_eq!(test.broker.ssh.identities(&test.broker).unwrap().len(), 1);
    let error = generate(&test, json!({}))["error"].clone();
    assert_eq!(error, "the vault already has 64 SSH-key entries, the most akdbx reads");
}

#[test]
fn an_rsa_signature_uses_the_hash_of_the_request() {
    let key = load_private_key(RSA, Some("not needed")).unwrap();
    for (flags, algorithm) in [(0, "ssh-rsa"), (2, "rsa-sha2-256"), (4, "rsa-sha2-512"), (6, "rsa-sha2-512")]
    {
        let signature = key.sign(b"synthetic data", flags).unwrap();
        let mut reader = wire::Reader(&signature);
        assert_eq!(reader.string(), Some(algorithm.as_bytes()));
        assert_eq!(reader.string().map(<[u8]>::len), Some(256));
        assert!(reader.is_empty());
    }
}

#[test]
fn a_damaged_key_file_is_refused() {
    for file in [ED25519, P256, RSA] {
        for size in (0..file.len()).step_by(97) {
            assert!(load_private_key(&file[..size], Some(PASSPHRASE)).is_err());
        }
    }
    let large = vec![b'x'; MAX_KEY_BYTES + 1];
    let error = SshKeyError::Refused("private key attachment is missing or too large");
    assert_eq!(load_private_key(&large, None).err(), Some(error));
}

#[test]
fn an_unknown_algorithm_is_named_only_for_a_well_formed_key() {
    // PKCS #8 with the algorithm 1.2 and these parameters.
    let error = |parameters: &[u8]| {
        let size = parameters.len() as u8;
        let head = [0x30, size + 11, 2, 1, 0, 0x30, size + 3, 6, 1, 0x2a];
        let data = base64::engine::general_purpose::STANDARD.encode([&head, parameters, &[4, 1, 0]].concat());
        let file = format!("-----BEGIN PRIVATE KEY-----\n{data}\n-----END PRIVATE KEY-----\n");
        load_private_key(file.as_bytes(), None).err()
    };
    for (parameters, unsupported) in
        [(&[][..], true), (&[5, 0], true), (&[5], false), (&[0x86, 0x48, 0], false), (&[5, 0, 5, 0], false)]
    {
        let reason = match unsupported {
            true => {
                "private key uses an unsupported algorithm or encryption (encrypted OpenSSH keys need the bcrypt package)"
            }
            false => "private key could not be opened with the entry password",
        };
        assert_eq!(error(parameters), Some(SshKeyError::Refused(reason)), "{parameters:?}");
    }
}

#[test]
fn numbers_have_the_short_form_without_a_sign() {
    for (value, expected) in
        [(&[0u8, 0][..], &[0, 0, 0, 0][..]), (&[0, 1], &[0, 0, 0, 1, 1]), (&[0x80], &[0, 0, 0, 2, 0, 0x80])]
    {
        let mut output = Vec::new();
        wire::put_number(&mut output, value);
        assert_eq!(output, expected);
    }
}

#[test]
fn the_point_of_a_key_has_no_unused_bits() {
    // An EC key in PKCS #8 with this curve and a point that ends with a zero bit.
    let error = |curve: u8, unused: u8| {
        let mut point = vec![4; 65];
        point[64] = 2;
        let key =
            [&[0x30, 0x6b, 2, 1, 1, 4, 32][..], &[1; 32], &[0xa1, 0x44, 3, 0x42, unused], &point].concat();
        let oid = [6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1, 6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, curve];
        let head = [0x30, 0x81, 135, 2, 1, 0, 0x30, 19];
        let data = [&head[..], &oid, &[4, 109], &key].concat();
        let data = base64::engine::general_purpose::STANDARD.encode(data);
        let file = format!("-----BEGIN PRIVATE KEY-----\n{data}\n-----END PRIVATE KEY-----\n");
        match load_private_key(file.as_bytes(), None).err().unwrap() {
            SshKeyError::Refused(text) => text.contains("unsupported algorithm"),
            SshKeyError::Broken => panic!("another error"),
        }
    };
    // The form comes first, then the curve, and then the point.
    assert_eq!([error(9, 0), error(9, 1), error(9, 2)], [true, true, false]);
    assert_eq!([error(7, 0), error(7, 1)], [false, false]);
}

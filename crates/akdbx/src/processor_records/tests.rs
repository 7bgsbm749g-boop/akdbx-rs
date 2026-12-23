use super::*;
use crate::processor_list::sshsig;
use crate::ssh_keys::tests::new_key;
use chrono::TimeZone;

const PROCESSOR: &str = "https://pay.processor.test";

fn now() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 5, 20, 12, 0, 0).unwrap()
}

fn stamp(when: DateTime<Utc>) -> String {
    when.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

struct Signer(crate::ssh_keys::PrivateKey);

impl Signer {
    fn new() -> Signer {
        Signer(new_key().0)
    }

    fn submitters(&self) -> String {
        format!("owner namespaces=\"{NAMESPACE}\" {}\n", self.0.public_line())
    }

    fn submit(&self, action: Action, origin: &str, when: DateTime<Utc>) -> Object {
        let when = stamp(when);
        let signature = sshsig(&self.0, &message(action, origin, &when).unwrap()).unwrap();
        let mut submission = Object::from_iter([("action".to_owned(), json!(action.name()))]);
        submission.extend(record(action, origin, &when, &signature));
        submission
    }

    fn add(&self, base: &str, origin: &str, when: DateTime<Utc>) -> String {
        apply(base, &self.submit(Action::Add, origin, when)).unwrap()
    }
}

#[test]
fn the_embedded_list_is_canonical() {
    assert_eq!(parse(BUILT_IN).unwrap().dump(), BUILT_IN);
    assert!(!PROCESSOR_ORIGINS.is_empty());
    assert!(PROCESSOR_ORIGINS.iter().all(|origin| processor_origin(origin).is_some()));
}

#[test]
fn a_processor_is_an_exact_origin_on_a_registrable_domain() {
    assert_eq!(processor_origin(PROCESSOR), Some(PROCESSOR));
    assert_eq!(processor_origin("https://pay.processor.test:8443"), Some("https://pay.processor.test:8443"));
    for value in [
        "",
        "http://pay.processor.test",
        "https://pay.processor.test/",
        "https://pay.processor.test:443",
        "https://Pay.processor.test",
        "https://a@pay.processor.test",
        "https://192.0.2.10",
        "https://[::1]",
        "https://co.uk",
        "https://localhost",
        "https://pay_x.processor.test",
    ] {
        assert_eq!(processor_origin(value), None, "{value}");
    }
}

#[test]
fn one_approval_covers_the_site_on_the_default_port() {
    let approved = [PROCESSOR.to_owned(), "https://cards.other.test:8443".to_owned()];
    for origin in
        [PROCESSOR, "https://cards.processor.test", "https://processor.test", "https://cards.other.test:8443"]
    {
        assert!(approved_covers(origin, &approved), "{origin}");
    }
    for origin in ["https://pay.processor.test:8443", "https://cards.other.test", "https://processor.example"]
    {
        assert!(!approved_covers(origin, &approved), "{origin}");
    }
}

#[test]
fn a_malformed_list_is_refused() {
    let signed = Signer::new().add(BUILT_IN, PROCESSOR, now());
    parse(&signed).unwrap();
    for (old, new) in [
        ("\"version\": 1", "\"version\": 2"),
        ("\"version\": 1", "\"extra\": 1, \"version\": 1"),
        ("\"origins\"", "\"origin\""),
        ("\"removed\": []", "\"removed\": {}"),
        (PROCESSOR, "https://pay.processor.test/"),
        ("\"added\"", "\"removed\""),
        ("T12:", " 12:"),
        ("SSH SIGNATURE", "SIGNATURE"),
        ("}\n", ""),
    ] {
        assert!(signed.contains(old));
        assert_eq!(parse(&signed.replace(old, new)), Err(MALFORMED), "{old}");
    }
}

#[test]
fn one_signed_addition_and_one_signed_removal_pass() {
    let signer = Signer::new();
    let verify = |_: &str, data: &[u8], signature: &str| {
        let expected = sshsig(&signer.0, data).unwrap();
        if signature == expected { Ok("owner".to_owned()) } else { Err(INVALID) }
    };
    let added = signer.add(BUILT_IN, PROCESSOR, now());
    let (submission, who) = check(BUILT_IN, &added, &signer.submitters(), now(), &verify).unwrap();
    assert_eq!((submission["origin"].as_str(), who.as_str()), (Some(PROCESSOR), "owner"));
    let later = now() + TimeDelta::hours(1);
    let removal = signer.submit(Action::Remove, PROCESSOR, later);
    let removed = apply(&added, &removal).unwrap();
    let (submission, _) = check(&added, &removed, &signer.submitters(), later, &verify).unwrap();
    assert_eq!(submission, removal);
    assert!(find(&parse(&removed).unwrap().origins, PROCESSOR).is_none());
    // The same removal does not remove a newer addition.
    let again = signer.add(&removed, PROCESSOR, later + TimeDelta::seconds(1));
    let old = RecordError("the removal is older than the addition of this processor");
    assert_eq!(apply(&again, &removal), Err(old));
    let old = RecordError("the submission is older than the removal of this processor");
    assert_eq!(apply(&removed, &signer.submit(Action::Add, PROCESSOR, later)), Err(old));
}

#[test]
fn the_check_refuses_other_changes_and_times() {
    let signer = Signer::new();
    let accept = |_: &str, _: &[u8], _: &str| Ok("owner".to_owned());
    let refused = |head: &str| check(BUILT_IN, head, "", now(), &accept).unwrap_err().0;
    let good = signer.add(BUILT_IN, PROCESSOR, now());
    assert_eq!(
        refused(&good.replace("\"version\": 1,", "\"version\": 1, ")),
        "the list file must change only by the one signed record, in the canonical format"
    );
    let two = signer.add(&good, "https://b.processor.test", now());
    assert_eq!(refused(&two), "a submission adds or removes exactly one processor");
    assert_eq!(refused(BUILT_IN), "a submission adds or removes exactly one processor");
    assert_eq!(
        refused(&signer.add(BUILT_IN, PROCESSOR, now() + TimeDelta::hours(2))),
        "the submission time is in the future"
    );
    assert_eq!(
        refused(&signer.add(BUILT_IN, PROCESSOR, now() - TimeDelta::days(31))),
        "the submission is older than 30 days; send it again"
    );
    let listed = signer.submit(Action::Add, &PROCESSOR_ORIGINS[0], now());
    let error = RecordError("this processor is already on the built-in list");
    assert_eq!(apply(BUILT_IN, &listed), Err(error));
    let absent = signer.submit(Action::Remove, PROCESSOR, now());
    assert_eq!(apply(BUILT_IN, &absent), Err(RecordError("this processor is not on the built-in list")));
}

#[test]
#[cfg(unix)]
fn ssh_keygen_accepts_only_a_trusted_key_in_the_namespace() {
    if std::process::Command::new("ssh-keygen").arg("-?").output().is_err() {
        return;
    }
    let (signer, other) = (Signer::new(), Signer::new());
    let data = message(Action::Add, PROCESSOR, &stamp(now())).unwrap();
    let signature = sshsig(&signer.0, &data).unwrap();
    assert_eq!(ssh_verify(&signer.submitters(), &data, &signature), Ok("owner".to_owned()));
    let error = Err(RecordError("the signature is not from a trusted submitter key"));
    assert_eq!(ssh_verify(&other.submitters(), &data, &signature), error);
    assert_eq!(ssh_verify(&signer.submitters().replace(NAMESPACE, "git"), &data, &signature), error);
    assert_eq!(ssh_verify(&signer.submitters(), b"another text", &signature), error);
}

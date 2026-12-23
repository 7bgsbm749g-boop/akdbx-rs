use super::*;
use akdbx_kdbx::{Cipher, Kdf, NewEntry};

const KEY: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const URI: &str =
    "otpauth://totp/Example:synthetic-account?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example";

#[test]
fn rfc_6238_appendix_b_for_every_algorithm() {
    for (timestamp, codes) in [
        (59.0, ["94287082", "46119246", "90693936"]),
        (1111111109.0, ["07081804", "68084774", "25091201"]),
        (1111111111.0, ["14050471", "67062674", "99943326"]),
        (1234567890.0, ["89005924", "91819424", "93441116"]),
        (2000000000.0, ["69279037", "90698825", "38618901"]),
        (20000000000.0, ["65353130", "77737706", "47863826"]),
    ] {
        let algorithms = [(Algorithm::Sha1, 20), (Algorithm::Sha256, 32), (Algorithm::Sha512, 64)];
        for ((algorithm, length), code) in algorithms.into_iter().zip(codes) {
            let configuration = Configuration {
                secret: Zeroizing::new(b"1234567890".repeat(7)[..length].to_vec()),
                algorithm,
                digits: 8,
                period: 30,
                label: String::new(),
                issuer: String::new(),
            };
            assert_eq!(*code_at(&configuration, timestamp).unwrap(), code);
        }
    }
}

#[test]
fn an_invalid_clock_gives_no_code() {
    let configuration = parse_setup(KEY, "").unwrap();
    for timestamp in [-1.0, f64::INFINITY, f64::NAN, 30.0 * 2f64.powi(64)] {
        assert_eq!(code_at(&configuration, timestamp), Err(INVALID_CLOCK));
    }
    let before = 30.0 * 1e8 - 1e-6;
    assert_eq!(code_at(&configuration, before), code_at(&configuration, 30.0 * 1e8 - 1.0));
}

#[test]
fn keys_and_addresses_round_trip_without_the_key_in_debug_text() {
    let spaced = format!("{} {}", &KEY.to_lowercase()[..8], &KEY.to_lowercase()[8..]);
    let configuration = parse_setup(&spaced, "synthetic-account").unwrap();
    assert_eq!(*code_at(&configuration, 59.0).unwrap(), "287082");
    assert_eq!(parse_setup(&configuration.uri(), "").unwrap(), configuration);
    let other = parse_setup(&format!("{URI}&algorithm=SHA512&digits=8&period=60"), "").unwrap();
    assert_eq!((other.algorithm, other.digits, other.period), (Algorithm::Sha512, 8, 60));
    assert_eq!(parse_setup(&other.uri(), "").unwrap(), other);
    let text = format!("{configuration:?}");
    assert!(!text.contains(KEY) && !text.contains("49, 50"));
}

#[test]
fn invalid_setups_have_one_fixed_error() {
    let long = "x".repeat(4097);
    let short_key = "A".repeat(207);
    let mut values: Vec<String> =
        ["", &long, "123456", "abc!", "JBSWY3DP", &short_key].map(String::from).into();
    values.push("otpauth-migration://offline?data=synthetic".into());
    values.push(format!("{KEY}="));
    values.push(format!("{KEY}\n{KEY}"));
    values.push(format!("otpauth://totp/?secret={KEY}"));
    for (from, to) in [
        ("/totp/", "/hotp/"),
        ("://totp/", "://user@totp/"),
        ("Example:", "Different:"),
        ("Example:", "%FF:"),
        ("Example:", "Example%0A:"),
        ("Example:", "Example%XX:"),
    ] {
        values.push(URI.replace(from, to));
    }
    for end in [
        "#fragment",
        "&algorithm=MD5",
        "&algorithm=sha1",
        "&digits=7",
        "&period=0",
        "&period=14",
        "&period=121",
        "&period=NaN",
        "&period=30&period=60",
        "&counter=1",
        "&unexpected=value",
        "&secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
    ] {
        values.push(format!("{URI}{end}"));
    }
    for value in values {
        assert_eq!(parse_setup(&value, "").unwrap_err(), INVALID_SETUP, "{value}");
    }
}

#[test]
fn a_saved_setup_is_read_only_from_the_standard_field() {
    const KDF: Kdf = Kdf::Argon2 { id: false, iterations: 1, memory: 1 << 16, parallelism: 1, version: 0x13 };
    let mut vault = Vault::create(Some("p"), None, Cipher::Aes256, KDF, 4).unwrap();
    let group = vault.root_group().unwrap();
    let entry = vault.add_entry(group, NewEntry::default());
    assert!(!configured(&vault, entry));
    assert_eq!(read_configuration(&vault, entry), Err(NO_SETUP));
    for (value, error) in [
        ("", None),
        (KEY, Some(UNSUPPORTED_SETUP)),
        (&format!("{URI}&digits=7"), Some(INVALID_SETUP)),
        (&format!("otpauth://hotp/a?secret={KEY}"), Some(UNSUPPORTED_SETUP)),
    ] {
        entry.set_field(&mut vault, "otp", value, Some(true));
        assert!(configured(&vault, entry));
        assert!(error.is_none_or(|error| read_configuration(&vault, entry) == Err(error)));
        assert!(read_configuration(&vault, entry).is_err());
    }
    entry.set_field(&mut vault, "otp", URI, Some(true));
    assert_eq!(read_configuration(&vault, entry).unwrap(), parse_setup(URI, "").unwrap());
}

#[test]
fn origins_are_exact() {
    for url in [
        "",
        "http://example.com",
        "https://user@example.com",
        "https://example.com\\@evil.test",
        "https://exam\nple.com",
        "https://faß.test/login",
        "https://example.com:0",
        "https://example.com:65536",
        "https://a..b",
        "https://[::1",
        "https://xn--a-ecp.ru\u{7f}",
    ] {
        assert_eq!(https_origin(url), Err(INVALID_SITE), "{url:?}");
    }
    assert_eq!(https_origin(None), Err(INVALID_SITE));
    let origin = https_origin("HTTPS://EXAMPLE.com./login?a#b").unwrap();
    assert_eq!((origin.scheme, origin.host.as_str(), origin.port), ("https", "example.com.", 443));
    assert_eq!(https_origin("https://[2001:DB8:0::1]:8443").unwrap().host, "2001:db8::1");
    assert_ne!(
        https_origin("https://xn--fa-hia.test/challenge"),
        https_origin("https://fass.test/challenge")
    );
}

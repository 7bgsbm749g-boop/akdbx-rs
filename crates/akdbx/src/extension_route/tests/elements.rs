//! Pins and fills of cards, identities and verification codes.

use super::*;
use crate::card_processor::CheckoutKind::{Card, Code, Identity};
use crate::extension_route::facts::owner_on_site;
use crate::field_rules::BDAY_FIELDS;
use crate::reasons::refusal;

const AMAZON: &str = "https://www.amazon.co.uk/checkout/p/p-1/pay?pipelineType=Chewbacca&cartItemCount=1";
const AMAZON_FRAME: &str = "https://apx-security.amazon.co.uk/cpe/pm/register?widgetInstanceId=w-1";
const BIRTHDAY: &str = "1987-03-09";
const APPROVED: &str = "https://hosted.example.net";

/// A checkout page in tab 5 with these frames.
fn checkout(frames: &[(&str, &str, &str)]) -> Vec<(i64, Vec<Document>)> {
    let frames = frames.iter().map(|(id, url, parent)| frame(id, url, parent));
    vec![(5, [page("TOP", TOP)].into_iter().chain(frames).collect())]
}

fn pin(lab: &Lab, browser: &Browser, kind: CheckoutKind, document: &str, more: Value) -> Value {
    let field = if kind == Card { "cc-number" } else { "given-name" };
    let mut request = json!({"action": format!("pin-{}-target", kind.name()), "page_id": browser.page(5),
                             "frame_id": document, "top_url": TOP, "selector": "#field", "field": field,
                             "route": "extension"});
    request[format!("{}_protocol", kind.name())] = json!(1);
    lab.ask(request, more)
}

fn handle(lab: &Lab, kind: CheckoutKind) -> Value {
    lab.handle(if kind == Card { "search-cards" } else { "search-identities" }, "")
}

fn fill(lab: &Lab, kind: CheckoutKind, target: &Value, field: &str, more: Value) -> Value {
    fill_from(lab, kind, &handle(lab, kind), target, field, more)
}

fn fill_from(lab: &Lab, kind: CheckoutKind, handle: &Value, pin: &Value, field: &str, more: Value) -> Value {
    let mut request = json!({"action": format!("fill-{}", kind.name()), "handle": handle,
                             "target": pin["target"], "field": field});
    request[format!("{}_protocol", kind.name())] = json!(1);
    lab.ask(request, more)
}

/// The answer of a pin for this field, with its own token.
fn field_pinned(kind: CheckoutKind, field: &str, pin: &Value) -> Value {
    assert_eq!(pin["target"].as_str().map(str::len), Some(64), "{pin}");
    let mut expected = json!({"ok": true, "target": pin["target"], "expires_in": 30, "field": field});
    expected[format!("{}_delivery", kind.name())] = json!(DELIVERY);
    expected
}

fn receipt(kind: CheckoutKind, field: &str) -> Value {
    let mut expected = json!({"ok": true, "filled": field});
    expected[format!("{}_delivery", kind.name())] = json!(DELIVERY);
    expected
}

fn refused(kind: CheckoutKind) -> Value {
    cards::failure(kind.name(), false)
}

fn named(reason: &str, kind: CheckoutKind) -> Value {
    refusal(reason, &format!("{} fill", kind.name()))
}

/// Pin the card number of a document and fill it.
fn number_fills(lab: &Lab, browser: &Browser, document: &str, more: Value) {
    let pin = pin(lab, browser, Card, document, more);
    assert_eq!(pin, field_pinned(Card, "cc-number", &pin), "{document}");
    assert_eq!(fill(lab, Card, &pin, "cc-number", json!({})), receipt(Card, "cc-number"));
    assert_eq!(browser.model().filled.pop(), Some(json!({"value": NUMBER})));
}

// ----- cards -----

#[test]
fn a_card_goes_to_the_site_of_the_merchant_and_to_known_processors() {
    let lab = Lab::cards();
    let element = format!("{}#__shared_params__[version]=v3&componentName=card", stripe("card"));
    let (accessory, habanero) = (stripe("accessory-target"), stripe("habanero"));
    let browser = lab.attach(&checkout(&[
        ("SAME", "https://shop.example.com/pay", "TOP"),
        ("STRIPE", &accessory, "SAME"),
        ("CARD", &element, "TOP"),
        ("HABANERO", &habanero, "TOP"),
        ("SITE", "https://pay.example.com/card", "TOP"),
        ("ADYEN", "https://checkoutshopper-live.adyen.com/securedFields.html", "SAME"),
    ]));
    for document in ["TOP", "SAME", "STRIPE", "CARD", "HABANERO", "SITE", "ADYEN"] {
        number_fills(&lab, &browser, document, json!({}));
    }
    // With the address of the frame, the broker checks the rule before it asks the extension.
    number_fills(&lab, &browser, "HABANERO", json!({"frame_url": habanero}));
}

#[test]
fn an_owner_of_a_card_frame_must_be_on_the_site_of_the_frame() {
    let lab = Lab::cards();
    let browser = lab.attach(&checkout(&[("PAY", &stripe("habanero"), "TOP")]));
    for origin in ["https://js.stripe.com", "https://m.stripe.com"] {
        browser.model().owner_origin = Some(json!(origin));
        number_fills(&lab, &browser, "PAY", json!({}));
    }
    for origin in [
        json!("https://js.stripe.com.evil.test"),
        json!("https://stripe.network"),
        json!("http://m.stripe.com"),
        json!("https://m.stripe.com/path"),
        json!("null"),
        json!(7),
    ] {
        browser.model().owner_origin = Some(origin.clone());
        assert_eq!(pin(&lab, &browser, Card, "PAY", json!({})), named("frame-owner", Card), "{origin}");
        assert!(!browser.holds(&lab));
        assert_eq!(browser.model().calls.last().unwrap(), "release");
    }
    assert!(owner_on_site("https://payments.example.co.uk", "https://hpp.example.co.uk/s"));
    assert!(!owner_on_site("https://a.co.uk", "https://b.co.uk/s"));
}

#[test]
fn a_card_frame_outside_the_rule_is_refused_with_its_reason() {
    let habanero = stripe("habanero");
    let (lookalike, elsewhere) = (
        habanero.replace("js.stripe.com", "js.stripe.com.evil.test"),
        habanero.replace("js.stripe.com", "m.stripe.network"),
    );
    let frames = checkout(&[
        ("FOREIGN", "https://pay.attacker.example/frame", "TOP"),
        ("LOOK", &lookalike, "TOP"),
        ("OTHERHOST", &elsewhere, "TOP"),
        ("WRAP", "https://ads.example.net/", "TOP"),
        ("DEEP", &habanero, "WRAP"),
        ("DEEPSITE", "https://pay.example.com/card", "WRAP"),
        ("HTTP", "http://shop.example.com/pay", "TOP"),
        ("PAY", &habanero, "TOP"),
    ]);
    let url = json!({"frame_url": habanero});
    let old_keys = json!({"processor": "stripe", "processor_protocol": 1});
    for (document, more, version, reason, asked) in [
        ("FOREIGN", json!({}), None, Some("frame-not-processor"), true),
        ("LOOK", json!({}), None, Some("frame-not-processor"), true),
        ("OTHERHOST", json!({}), None, Some("frame-not-processor"), true),
        ("DEEP", json!({}), None, Some("frame-cross-site"), true),
        ("DEEPSITE", json!({}), None, Some("frame-cross-site"), true),
        ("HTTP", json!({}), None, Some("page-insecure"), true),
        ("TOP", json!({"frame_url": format!("{TOP}?other")}), None, Some("frame-changed"), true),
        ("FOREIGN", url.clone(), None, Some("frame-changed"), true),
        ("PAY", old_keys, None, None, false),
        ("PAY", json!({}), Some("0.26.0.1"), None, true),
        ("PAY", url, Some("0.26.0.1"), None, false),
    ] {
        let lab = Lab::cards();
        let version = Some(version.unwrap_or(built_version()));
        let browser = lab.attach_as(As { version, ..As::default() }, &frames);
        let expected = reason.map_or(refused(Card), |reason| named(reason, Card));
        assert_eq!(pin(&lab, &browser, Card, document, more.clone()), expected, "{document} {more}");
        assert_eq!(browser.called("pin"), usize::from(asked));
        assert!(!browser.holds(&lab));
    }
}

#[test]
fn a_storefront_and_its_payment_host_are_one_site() {
    let com = AMAZON_FRAME.replace("amazon.co.uk", "amazon.com");
    let evil = AMAZON_FRAME.replace("amazon.co.uk", "amazon.co.uk.evil.test");
    let mut tabs = checkout(&[
        ("APX", AMAZON_FRAME, "TOP"),
        ("SAME", "https://www.amazon.co.uk/wrap", "TOP"),
        ("DEEP", AMAZON_FRAME, "SAME"),
        ("COM", &com, "TOP"),
        ("WRAPCOM", "https://www.amazon.com/wrap", "TOP"),
        ("UNDER", AMAZON_FRAME, "WRAPCOM"),
        ("EVIL", &evil, "TOP"),
    ]);
    tabs[0].1[0].url = AMAZON.to_owned();
    let lab = Lab::cards();
    let browser = lab.attach(&tabs);
    let top = json!({"top_url": AMAZON});
    for document in ["DEEP", "TOP", "SAME"] {
        number_fills(&lab, &browser, document, top.clone());
    }
    for (document, reason) in
        [("COM", "frame-not-processor"), ("EVIL", "frame-not-processor"), ("UNDER", "frame-cross-site")]
    {
        assert_eq!(pin(&lab, &browser, Card, document, top.clone()), named(reason, Card));
        assert!(!browser.holds(&lab));
    }
    // Every part of the card; the name says autocomplete="name", so the agent names its purpose.
    for (field, purpose, format, value) in [
        ("cc-number", Value::Null, Value::Null, NUMBER),
        ("cc-exp", Value::Null, json!("MM/YY"), "09/99"),
        ("cc-csc", Value::Null, Value::Null, CARD_VALUES[4]),
        ("cc-name", json!("cc-name"), Value::Null, CARD_VALUES[0]),
    ] {
        let more = json!({"top_url": AMAZON, "field": field, "field_purpose": purpose});
        let pin = pin(&lab, &browser, Card, "APX", more);
        assert_eq!(fill(&lab, Card, &pin, field, json!({"format": format})), receipt(Card, field));
        assert_eq!(browser.model().filled.pop(), Some(json!({"value": value})));
    }
}

#[test]
fn a_purpose_of_a_card_field_needs_an_extension_that_applies_it() {
    let lab = Lab::cards();
    let purpose = json!({"field": "cc-exp-month", "field_purpose": "cc-exp-month"});
    let old = lab.attach_as(As { version: Some("0.17.0.3"), ..As::default() }, &checkout(&[]));
    assert_eq!(pin(&lab, &old, Card, "TOP", purpose.clone()), refused(Card));
    assert!(old.model().calls.is_empty());

    let browser = lab.attach(&checkout(&[]));
    for more in [
        json!({"field_purpose": "cc-exp-month"}),
        json!({"field_purpose": "cc-number", "processor": "stripe", "processor_protocol": 1}),
        json!({"field": "cc-exp", "field_purpose": "postal-code"}),
        json!({"allow_autocomplete_off": true}),
    ] {
        assert_eq!(pin(&lab, &browser, Card, "TOP", more.clone()), refused(Card), "{more}");
    }
    assert!(browser.model().calls.is_empty());
    let more = with(purpose, json!({"allow_autocomplete_off": true}));
    assert_eq!(pin(&lab, &browser, Card, "TOP", more)["ok"], true);
    let spec = json!({"selector": "#field", "field": "cc-exp-month", "field_purpose": "cc-exp-month",
                      "allow_autocomplete_off": true});
    assert_eq!(browser.model().pins.values().next().unwrap()["spec"], spec);
}

#[test]
fn a_digest_of_an_address_is_only_for_a_frame_that_the_browser_found() {
    let lab = Lab::cards();
    let origin = "https://js.stripe.com";
    let browser = lab.attach(&checkout(&[("CARD", origin, "TOP")]));
    let leaf = json!({"document_id": "CARD", "url": origin, "url_sha256": "a".repeat(64)});
    let chain = |leaf: Value| Some(json!([{"document_id": "TOP", "url": TOP}, leaf]));
    browser.model().chain = chain(leaf.clone());
    // The model compares the sealed facts, which have the digest.
    number_fills(&lab, &browser, "CARD", json!({}));
    assert_eq!(pin(&lab, &browser, Card, "CARD", json!({"frame_url": origin}))["ok"], false);
    for bad in [
        json!({"url_sha256": "wrong"}),
        json!({"url": format!("{origin}/path")}),
        json!({"url": "http://example.com"}),
    ] {
        browser.model().chain = chain(with(leaf.clone(), bad));
        assert_eq!(pin(&lab, &browser, Card, "CARD", json!({}))["ok"], false);
    }
}

// ----- identities -----

fn with_identity(values: &[(&str, &str)]) -> Lab {
    let lab = Lab::empty();
    lab.add(|vault| identity(vault, "Home", values));
    lab
}

#[test]
fn a_detail_of_a_person_stays_in_the_origin_of_the_page() {
    let lab = with_identity(&[("given-name", "Synthetic")]);
    let browser = lab.attach(&checkout(&[("FOREIGN", "https://maps.example.net/", "TOP")]));
    let foreign = pin(&lab, &browser, Identity, "FOREIGN", json!({}));
    assert_eq!(foreign, named("frame-cross-site", Identity));
    let pin = pin(&lab, &browser, Identity, "TOP", json!({}));
    assert_eq!(pin, field_pinned(Identity, "given-name", &pin));
    assert_eq!(fill(&lab, Identity, &pin, "given-name", json!({})), receipt(Identity, "given-name"));
    assert_eq!(browser.model().filled, [json!({"value": "Synthetic"})]);
}

#[test]
fn a_birthday_needs_the_present_extension_and_gives_only_the_chosen_part() {
    let lab = with_identity(&[("bday", BIRTHDAY)]);
    let habanero = stripe("habanero");
    let tabs = checkout(&[("PAY", &habanero, "TOP")]);
    let day = |more| with(json!({"field": "bday-day"}), more);
    for version in [None, Some("0.30.3.15776"), Some("0.31.0"), Some("0.31.0.22672"), Some(&*other_build())] {
        let old = lab.attach_as(As { version, ..As::default() }, &tabs);
        assert_eq!(pin(&lab, &old, Identity, "TOP", day(json!({})))["ok"], false);
        assert!(old.model().calls.is_empty());
    }
    let browser = lab.attach(&tabs);
    for (document, more) in [
        ("TOP", json!({"phone_digit": 1, "of_last": 4})),
        ("TOP", json!({"field_purpose": "bday-month"})),
        ("PAY", json!({"frame_url": habanero, "address_processor": true})),
    ] {
        assert_eq!(pin(&lab, &browser, Identity, document, day(more)), refused(Identity));
    }
    assert!(browser.model().calls.is_empty());
    let changed = format!("{TOP}changed");
    for (document, more) in [
        ("PAY", json!({"frame_url": habanero})),
        ("TOP", json!({"frame_url": changed})),
        ("TOP", json!({"top_url": changed})),
    ] {
        assert_eq!(pin(&lab, &browser, Identity, document, day(more))["ok"], false);
    }
    // A refused fill uses up the pin.
    let now = lab.bench.broker.clock.now();
    for (field, more) in [
        ("bday", json!({})),
        ("bday-month", json!({})),
        ("bday-day", json!({"format": "national"})),
        ("bday-day", json!({"notify_page": false})),
        ("bday-day", json!({"identity_protocol": true})),
        ("bday-day", json!({"start_deadline": now})),
    ] {
        let target = pin(&lab, &browser, Identity, "TOP", day(json!({})));
        assert_eq!(fill(&lab, Identity, &target, field, more.clone()), refused(Identity), "{field} {more}");
        assert!(!browser.holds(&lab));
        assert_eq!(fill(&lab, Identity, &target, "bday-day", json!({})), refused(Identity));
    }
    let target = pin(&lab, &browser, Identity, "TOP", day(json!({})));
    lab.bench.wait(TTL);
    assert_eq!(fill(&lab, Identity, &target, "bday-day", json!({})), refused(Identity));
    let target = pin(&lab, &browser, Identity, "TOP", day(json!({})));
    browser.channel.set_stale();
    assert_eq!(fill(&lab, Identity, &target, "bday-day", json!({})), refused(Identity));
    assert_eq!(browser.called("fill"), 0);

    let browser = lab.attach(&tabs);
    for (field, value) in BDAY_FIELDS.iter().map(|field| match *field {
        "bday-day" => ("bday-day", "09"),
        "bday-month" => ("bday-month", "03"),
        "bday-year" => ("bday-year", "1987"),
        field => (field, BIRTHDAY),
    }) {
        let target = pin(&lab, &browser, Identity, "TOP", json!({"field": field, "field_purpose": field}));
        assert_eq!(fill(&lab, Identity, &target, field, json!({})), receipt(Identity, field));
        assert_eq!(browser.model().filled.pop(), Some(json!({"value": value})));
        assert_eq!(fill(&lab, Identity, &target, field, json!({})), refused(Identity));
    }
    let (target, handle) = (pin(&lab, &browser, Identity, "TOP", day(json!({}))), handle(&lab, Identity));
    lab.bench.broker.lock();
    let answer = fill_from(&lab, Identity, &handle, &target, "bday-day", json!({}));
    assert_eq!(answer["error"], "vault locked");
    assert!(!browser.holds(&lab) && browser.model().filled.is_empty());
}

#[test]
fn a_birthday_that_is_no_day_never_leaves() {
    for day in ["", "1987-02-29", "1987-13-02", "9999-01-01", " 1987-03-09"] {
        let lab = with_identity(&[("bday", day)]);
        let browser = lab.attach(&checkout(&[]));
        let target = pin(&lab, &browser, Identity, "TOP", json!({"field": "bday-year"}));
        assert_eq!(fill(&lab, Identity, &target, "bday-year", json!({})), refused(Identity), "{day}");
        assert_eq!(browser.called("fill"), 0);
    }
}

#[test]
fn a_national_number_needs_its_country_and_the_present_extension() {
    let lab = with_identity(&[("tel", "+1 (555) 010-0128")]);
    let habanero = stripe("habanero");
    let tabs = checkout(&[("PAY", &habanero, "TOP")]);
    let field = |more| with(json!({"field": "tel-national"}), more);
    let address = json!({"frame_url": habanero, "address_processor": true});
    let old = lab.attach_as(As { version: Some("0.30.2.123"), ..As::default() }, &tabs);
    assert_eq!(pin(&lab, &old, Identity, "TOP", field(json!({}))), refused(Identity));
    assert_eq!(pin(&lab, &old, Identity, "PAY", field(address.clone())), refused(Identity));
    assert!(old.model().calls.is_empty());

    let browser = lab.attach(&tabs);
    for more in [
        json!({"phone_digit": 1, "of_last": 4}),
        json!({"field_purpose": "tel"}),
        json!({"field_purpose": "tel-national", "allow_autocomplete_off": true}),
    ] {
        assert_eq!(pin(&lab, &browser, Identity, "TOP", field(more)), refused(Identity));
    }
    assert!(browser.model().calls.is_empty());
    assert_eq!(pin(&lab, &browser, Identity, "PAY", field(json!({"frame_url": habanero})))["ok"], false);
    let national = json!({"format": "national", "calling_code": "1"});
    let changed = |more| with(national.clone(), more);
    for (name, more) in [
        ("tel-national", json!({})),
        ("tel-national", json!({"format": "national"})),
        ("tel-national", changed(json!({"format": "international"}))),
        ("tel-national", changed(json!({"calling_code": "44"}))),
        ("tel", national.clone()),
        ("tel", json!({})),
        ("email", json!({})),
    ] {
        let target = pin(&lab, &browser, Identity, "TOP", field(json!({})));
        assert_eq!(fill(&lab, Identity, &target, name, more.clone()), refused(Identity), "{name} {more}");
        assert!(!browser.holds(&lab));
    }
    assert_eq!(browser.called("fill"), 0);
    for (document, more) in [("TOP", json!({})), ("PAY", address)] {
        let target = pin(&lab, &browser, Identity, document, field(more));
        let answer = fill(&lab, Identity, &target, "tel-national", national.clone());
        assert_eq!(answer, receipt(Identity, "tel-national"));
        assert_eq!(browser.model().filled.pop(), Some(json!({"value": "5550100128"})));
    }
}

#[test]
fn a_box_of_a_phone_number_gets_only_the_last_digits() {
    let lab = with_identity(&[("tel", "+1 (555) 010-0128")]);
    let digit = json!({"field": "tel", "phone_digit": 1, "of_last": 4});
    let old = lab.attach_as(As { version: Some("0.19.0.3"), ..As::default() }, &checkout(&[]));
    assert_eq!(pin(&lab, &old, Identity, "TOP", digit.clone()), refused(Identity));
    assert!(old.model().calls.is_empty());
    let browser = lab.attach(&checkout(&[]));
    for more in [json!({"of_last": null}), json!({"phone_digit": 5}), json!({"field_purpose": "tel"})] {
        assert_eq!(pin(&lab, &browser, Identity, "TOP", with(digit.clone(), more)), refused(Identity));
    }
    assert!(browser.model().calls.is_empty());
    let target = pin(&lab, &browser, Identity, "TOP", digit);
    let spec = json!({"selector": "#field", "field": "tel", "phone_digit": 1, "of_last": 4});
    assert_eq!(browser.model().pins.values().next().unwrap()["spec"], spec);
    assert_eq!(fill(&lab, Identity, &target, "tel", json!({})), receipt(Identity, "tel"));
    assert_eq!(browser.model().filled, [json!({"value": "0128"})]);
}

#[test]
fn an_address_goes_to_a_processor_only_when_the_request_says_so() {
    let lab = with_identity(&[("given-name", "Synthetic"), ("tel", "+1 (555) 010-0128")]);
    let (habanero, custom) = (stripe("habanero"), format!("{APPROVED}/address"));
    let sibling = "https://pay.example.com/form";
    let browser = lab.attach(&checkout(&[
        ("PAY", &habanero, "TOP"),
        ("SIBLING", sibling, "TOP"),
        ("CUSTOM", &custom, "TOP"),
        ("NESTED", &habanero, "CUSTOM"),
    ]));
    let address = |url: &str| json!({"address_processor": true, "frame_url": url});
    let digit = json!({"field": "tel", "phone_digit": 1, "of_last": 4});
    for (document, more) in [
        ("PAY", json!({"frame_url": habanero})),
        ("PAY", json!({"address_processor": true})),
        ("SIBLING", address(sibling)),
        ("CUSTOM", address(&custom)),
        ("NESTED", address(&habanero)),
        ("TOP", address(TOP)),
        ("PAY", with(address(&habanero), digit)),
    ] {
        assert_eq!(pin(&lab, &browser, Identity, document, more.clone())["ok"], false, "{document} {more}");
    }
    let fills = |target: &Value| fill(&lab, Identity, target, "given-name", json!({}))["ok"] == true;
    assert!(fills(&pin(&lab, &browser, Identity, "PAY", address(&habanero))));
    browser.model().owner_origin = Some(json!("https://m.stripe.com"));
    assert!(fills(&pin(&lab, &browser, Identity, "PAY", address(&habanero))));
    browser.model().owner_origin = Some(json!("https://evil.example.net"));
    let owned = pin(&lab, &browser, Identity, "PAY", address(&habanero));
    assert_eq!(owned, named("frame-owner", Identity));
    assert!(!browser.holds(&lab));
    browser.model().owner_origin = None;

    // The user can take an approval back between the pin and the fill.
    approve(&lab, APPROVED);
    let target = pin(&lab, &browser, Identity, "CUSTOM", address(&custom));
    assert_eq!(target["ok"], true);
    withdraw(&lab);
    assert!(!fills(&target));
    assert_eq!(browser.model().filled, vec![json!({"value": "Synthetic"}); 2]);
}

// ----- verification codes -----

fn no_approval() -> Vec<String> {
    Vec::new()
}

/// The manager of code pins, as the broker's text commands use it.
struct Codes<'a> {
    lab: &'a Lab,
    targets: RoutedTargets<NoBrowser>,
}

impl Codes<'_> {
    fn new(lab: &Lab) -> Codes<'_> {
        Codes { lab, targets: RoutedTargets::new(NoBrowser(Code), lab.hub().clone(), None, None) }
    }

    fn pin(&self, browser: &Browser, more: Value) -> Result<Value, PinError> {
        let request = json!({"action": "pin-code-target", "code_protocol": 1, "page_id": browser.page(5),
                             "frame_id": "TOP", "top_url": TOP, "frame_url": TOP, "selector": "#otp",
                             "field": "one-time-code", "route": "extension"});
        let context = PinContext { approved: &no_approval, passed: None };
        self.targets.pin(with(request, more).as_object().unwrap(), context)
    }

    fn fill(&self, pin: &Value) -> Result<Value, TargetError> {
        let pin = self.targets.take(pin["target"].as_str().unwrap())?;
        let deadline = Some(self.lab.bench.broker.clock.now() + 4.0);
        let fill = Fill {
            value: "482913",
            field: "one-time-code",
            ready: &|| true,
            deadline,
            notify_page: false,
            approved: &no_approval,
        };
        Ok(self.targets.fill(pin, &fill))
    }
}

#[test]
fn a_code_fills_its_own_pin_once() {
    let lab = Lab::empty();
    let codes = Codes::new(&lab);
    let otp = format!("{TOP}/otp");
    let browser = lab.attach(&checkout(&[("SAME", &otp, "TOP")]));
    for (document, url) in [("TOP", TOP), ("SAME", otp.as_str())] {
        let pin = codes.pin(&browser, json!({"frame_id": document, "frame_url": url})).unwrap();
        assert_eq!(pin, field_pinned(Code, "one-time-code", &pin));
        let held = json!({"kind": "code", "spec": {"selector": "#otp", "field": "one-time-code"}});
        assert_eq!(*browser.model().pins.values().next().unwrap(), held);
        assert_eq!(codes.fill(&pin), Ok(receipt(Code, "one-time-code")));
        assert_eq!(browser.model().filled.pop(), Some(json!({"value": "482913"})));
        assert_eq!(codes.fill(&pin), Err(TargetError::Unavailable));
    }
    assert!(!browser.holds(&lab));
}

#[test]
fn a_code_pin_needs_the_exact_address_of_a_frame_of_the_origin() {
    let lab = Lab::empty();
    let codes = Codes::new(&lab);
    let (foreign, site) = ("https://pay.example.net/otp", "https://auth.example.com/otp");
    let mut tabs = checkout(&[("FOREIGN", foreign, "TOP"), ("SITE", site, "TOP")]);
    let plain = "http://shop.example.com/checkout";
    tabs.push((6, vec![page("PLAIN", plain)]));
    let browser = lab.attach(&tabs);
    let insecure =
        json!({"page_id": browser.page(6), "frame_id": "PLAIN", "top_url": plain, "frame_url": plain});
    for (more, reason) in [
        (json!({"frame_url": null}), None),
        (json!({"frame_url": format!("{TOP}?other")}), Some("frame-changed")),
        (json!({"frame_id": "FOREIGN", "frame_url": foreign}), Some("frame-cross-site")),
        (json!({"frame_id": "SITE", "frame_url": site}), Some("frame-cross-site")),
        (json!({"field": "cc-number"}), None),
        (insecure, Some("page-insecure")),
        (json!({"field_purpose": "one-time-code"}), None),
    ] {
        let Err(PinError::Target(error)) = codes.pin(&browser, more.clone()) else { panic!("{more}") };
        assert_eq!(error.reason(), reason, "{more}");
        assert!(!browser.holds(&lab));
    }
    let Err(PinError::Slot(error)) = codes.pin(&browser, json!({"browser_slot": "slot1"})) else { panic!() };
    assert_eq!(
        error.0,
        "browser slot applies only to the cdp route; omit --browser-slot with --route extension"
    );
    let old = lab.attach_as(As { version: Some("0.12.0.7"), ..As::default() }, &checkout(&[]));
    assert!(codes.pin(&old, json!({})).is_err() && old.model().calls.is_empty());
}

#[test]
fn a_refused_code_uses_up_the_pin_and_only_a_started_fill_is_uncertain() {
    let lab = with_identity(&[("given-name", "Synthetic")]);
    let codes = Codes::new(&lab);
    let browser = lab.attach(&checkout(&[]));
    let gone = |pin: &Value| {
        assert_eq!(codes.fill(pin), Err(TargetError::Unavailable));
        assert!(!browser.holds(&lab));
    };
    // A pin of another kind, and a code pin for another kind of value.
    gone(&pin(&lab, &browser, Identity, "TOP", json!({})));
    let code = codes.pin(&browser, json!({})).unwrap();
    assert_eq!(fill(&lab, Identity, &code, "given-name", json!({})), refused(Identity));
    assert!(!browser.holds(&lab));
    let webhook = codes.pin(&browser, json!({"field": "webhook-url"})).unwrap();
    assert_eq!(codes.fill(&webhook), Ok(refused(Code)));
    let late = codes.pin(&browser, json!({})).unwrap();
    lab.bench.wait(TTL);
    assert_eq!(codes.fill(&late), Ok(refused(Code)));
    assert!(!browser.holds(&lab));
    assert_eq!(browser.called("fill"), 0);
    for (state, started) in [("refused", false), ("uncertain", true)] {
        browser.model().fill_state = Some(state);
        let pin = codes.pin(&browser, json!({})).unwrap();
        assert_eq!(codes.fill(&pin), Ok(cards::failure("code", started)));
    }
}

#[test]
fn a_refusal_names_only_a_known_check() {
    let lab = Lab::cards();
    let codes = Codes::new(&lab);
    let browser = lab.attach(&checkout(&[]));
    let reasons = |reason: Value| {
        browser.model().pin_reason = Some(reason);
        let Err(PinError::Target(code)) = codes.pin(&browser, json!({})) else { panic!() };
        [Card, Identity]
            .map(|kind| pin(&lab, &browser, kind, "TOP", json!({})))
            .into_iter()
            .collect::<Vec<_>>()
            == [Card, Identity].map(|kind| code.reason().map_or(refused(kind), |reason| named(reason, kind)))
            && code.reason() == Some("field-hidden")
    };
    assert!(reasons(json!("field-hidden")));
    for other in [json!("no-such-check"), json!("tab-url"), json!("field hidden"), json!(7)] {
        assert!(!reasons(other.clone()));
        assert_eq!(pin(&lab, &browser, Card, "TOP", json!({})), refused(Card), "{other}");
    }
    assert!(!browser.holds(&lab));
}

const TEXT: &str = "G-482913 is your Google verification code.";

fn code_target(lab: &Lab, browser: &Browser, field: &str) -> Value {
    lab.bench.ask(json!({"action": "pin-code-target", "sms_protocol": 1, "page_id": browser.page(5),
                         "frame_id": "TOP", "top_url": TOP, "frame_url": TOP, "selector": "#otp",
                         "field": field, "route": "extension"}))
}

#[test]
fn a_text_stays_in_the_inbox_until_a_fill_has_started() {
    let lab = with_identity(&[("given-name", "Synthetic")]);
    let browser = lab.attach(&checkout(&[]));
    let sms = &lab.bench.broker.sms;
    let token = sms.add_source("iphone", "shortcut", false).unwrap();
    let inbox = || {
        let answer = lab.bench.ask(json!({"action": "sms-wait", "sms_protocol": 1}));
        answer["messages"].as_array().unwrap().iter().map(|text| text["id"].clone()).collect::<Vec<_>>()
    };
    let send = |target: &Value, message: &Value| {
        lab.bench.ask(json!({"action": "fill-sms-code", "sms_protocol": 1, "message": message,
                             "target": target["target"], "target_protocol": 1}))
    };
    sms.receive(&token, "Google", TEXT);
    let kept = inbox();
    let identity = pin(&lab, &browser, Identity, "TOP", json!({}));
    let webhook = code_target(&lab, &browser, "webhook-url");
    for target in [identity, webhook] {
        assert_eq!(send(&target, &kept[0]), refused(Code));
        assert!(!browser.holds(&lab) && inbox() == kept);
    }
    let late = code_target(&lab, &browser, "one-time-code");
    lab.bench.wait(TTL);
    assert_eq!(send(&late, &kept[0]), refused(Code));
    for (state, started) in [("refused", false), ("uncertain", true)] {
        browser.model().fill_state = Some(state);
        let target = code_target(&lab, &browser, "one-time-code");
        assert_eq!(send(&target, &kept[0]), cards::failure("code", started));
        assert_eq!(inbox().is_empty(), started);
    }
    browser.model().fill_state = None;
    lab.bench.wait(crate::sms::DUPLICATE_WINDOW);
    sms.receive(&token, "Google", TEXT);
    let (message, target) = (inbox().remove(0), code_target(&lab, &browser, "one-time-code"));
    assert_eq!(target, field_pinned(Code, "one-time-code", &target));
    assert_eq!(send(&target, &message), receipt(Code, "one-time-code"));
    assert_eq!(browser.model().filled, [json!({"value": "482913"})]);
    let again = json!({"ok": false, "error": "unknown or expired SMS message"});
    assert_eq!(send(&target, &message), again);
}

#[test]
fn the_address_of_a_webhook_goes_only_into_its_own_field() {
    let lab = Lab::empty();
    let browser = lab.attach(&checkout(&[]));
    let add = |name: &str, target: &Value| {
        lab.bench.ask(json!({"action": "sms-add-source", "sms_protocol": 1, "name": name, "kind": "twilio",
                             "target": target["target"], "target_protocol": 1}))
    };
    let target = code_target(&lab, &browser, "webhook-url");
    let mut expected = json!({"ok": true, "name": "twilio-us", "kind": "twilio"});
    expected = with(expected, receipt(Code, "webhook-url"));
    assert_eq!(add("twilio-us", &target), expected);
    let filled = browser.model().filled.pop().unwrap();
    let token = filled["value"].as_str().unwrap().strip_prefix("https://node.example:9443/sms/in/").unwrap();
    assert_eq!(lab.bench.broker.sms.source_for(token).unwrap().name, "twilio-us");
    let log = lab.bench.ask(json!({"action": "fill-log"}));
    let line = &log["lines"][0];
    assert_eq!(
        [&line["action"], &line["outcome"], &line["mode"], &line["route"]],
        ["sms-add-source", "filled", "webhook-url", DELIVERY]
    );
    assert!(!log.to_string().contains(token));
    let target = code_target(&lab, &browser, "one-time-code");
    assert_eq!(add("other", &target)["ok"], false);
    assert!(browser.model().filled.is_empty() && !browser.holds(&lab));
}

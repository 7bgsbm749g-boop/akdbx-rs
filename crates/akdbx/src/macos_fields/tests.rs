use super::fake::Fake;
use super::*;
use crate::json::json;

const WINDOW: usize = 1;
const NAME: usize = 3;
const PASSWORD: usize = 4;
const SHOWN: usize = 5;

/// An application with a group around a text field, a secure field, and a text view that shows a value.
fn app() -> Fake {
    let field = |role: &str, y: i64, parent: usize| {
        json!({"pid": 7, "settable": {"AXValue": true}, "children": [], "attributes": {
            "AXRole": role, "AXEnabled": true, "AXParent": {"node": parent}, "AXNumberOfCharacters": 0,
            "AXPosition": {"point": [10, y]}, "AXSize": {"size": [100, 20]}}})
    };
    let mut nodes = json!([
        {"pid": 7, "attributes": {"AXRole": "AXApplication", "AXFrontmost": true,
            "AXFocusedWindow": {"node": WINDOW}, "AXFocusedUIElement": {"node": NAME}}},
        {"pid": 7, "children": [2, PASSWORD, SHOWN], "attributes": {"AXRole": "AXWindow", "AXMinimized": false}},
        {"pid": 7, "children": [NAME], "parameterized": ["AXOther"],
         "attributes": {"AXRole": "AXGroup", "AXParent": {"node": WINDOW}}},
        field("AXTextField", 0, 2),
        field("AXTextField", 100, WINDOW),
        field("AXTextArea", 200, WINDOW),
    ]);
    let secure = &mut nodes[PASSWORD];
    secure["mask"] = "\u{f79a}".into();
    secure["attributes"]["AXSubrole"] = "AXSecureTextField".into();
    secure["attributes"]["AXValue"] = "".into();
    secure["attributes"].as_object_mut().unwrap().remove("AXNumberOfCharacters");
    let shown = &mut nodes[SHOWN];
    shown["settable"] = json!({"AXValue": false, "AXSelectedText": false});
    shown["text"] = "key-🐈".into();
    shown["attributes"]["AXNumberOfCharacters"] = 6.into();
    shown["attributes"].as_object_mut().unwrap().remove("AXEnabled");
    let screen = json!([{"at": [60, 10], "node": NAME}, {"at": [60, 110], "node": PASSWORD},
                        {"at": [60, 210], "node": SHOWN}]);
    let identity = json!(["/Applications/Example.app/Contents/MacOS/Example", 5, 6]);
    Fake::new(json!({"trusted": true, "identity": identity, "nodes": nodes, "screen": screen}))
}

fn window(fake: &Fake) -> Box<dyn FieldSession> {
    open(fake.clone(), 7).unwrap().remove(0)
}

fn refused(fake: &Fake) -> Option<FieldError> {
    open(fake.clone(), 7).err()
}

fn change(fake: &Fake, node: usize, name: &str, value: Value) {
    fake.0.lock()["nodes"][node]["attributes"][name] = value;
}

const OK: &dyn Fn() -> Result<f64> = &|| Ok(1.0);

#[test]
fn the_controls_of_a_window_are_described_filled_and_read() {
    let fake = app();
    let session = window(&fake);
    let facts = |masked, readonly, multiline| Facts { masked, readonly, multiline, detail: String::new() };
    let expected = [facts(false, false, false), facts(true, false, false), facts(false, true, true)];
    assert_eq!(session.count(), 3);
    for (index, facts) in expected.iter().enumerate() {
        assert_eq!(&session.describe(index).unwrap(), facts);
    }
    assert_eq!(session.focus(&[0, 1, 2]), Ok(0));
    assert!(session.focus(&[1, 2]).is_err() && session.focus(&[0, 0]).is_err());
    for (index, value) in [(0, "alice"), (1, "pássword-🐈")] {
        session.prepare(index, value).unwrap();
        session.write(index, value, OK).unwrap();
        assert_eq!(fake.0.lock()["nodes"][NAME + index]["text"], value);
    }
    session.check(&[0, 1], &expected[..2], 0).unwrap();
    assert!(session.check(&[0, 1], &expected[1..], 0).is_err());
    assert!(session.check(&[0, 1], &expected[..2], 1).is_err());
    assert_eq!(session.read(2).unwrap().as_str(), "key-🐈");
    assert!(session.read(0).is_err() && session.read(1).is_err() && session.prepare(2, "x").is_err());
    // The text grew after its length was read, or it holds half of a character.
    change(&fake, SHOWN, "AXNumberOfCharacters", json!(7));
    assert!(session.read(2).is_err());
    change(&fake, SHOWN, "AXNumberOfCharacters", json!(5));
    assert!(session.read(2).is_err());
}

#[test]
fn a_write_counts_only_when_the_field_holds_the_whole_value() {
    let fake = app();
    let session = window(&fake);
    for value in ["x".repeat(MAX_TEXT + 1), "🐈".repeat(MAX_TEXT / 2 + 1)] {
        assert!(session.prepare(0, &value).is_err());
    }
    session.prepare(0, &"🐈".repeat(MAX_TEXT / 2)).unwrap();
    // A refusal directly before the write changes nothing.
    assert!(session.write(1, "late", &|| Err(UNAVAILABLE)).is_err());
    assert!(fake.0.lock()["nodes"][PASSWORD]["text"].is_null());
    fake.0.lock()["nodes"][PASSWORD]["limit"] = 8.into();
    assert!(session.write(1, "123456789", OK).is_err());
    session.write(1, "12345678", OK).unwrap();
    // A secure field that gives its text back proves nothing.
    fake.0.lock()["nodes"][PASSWORD]["mask"] = "x".into();
    assert!(session.write(1, "1234", OK).is_err() && session.prepare(1, "1234").is_err());
    fake.0.lock()["nodes"][NAME]["write"] = json!({"error": -25200});
    assert!(session.write(0, "alice", OK).is_err());
}

#[test]
fn web_content_anywhere_in_the_window_is_refused() {
    for (role, parameterized) in [
        ("AXWebArea", json!([])),
        ("AXHTMLContent", json!([])),
        ("AXGroup", json!(["AXConvertRelativeFrame"])),
        ("AXGroup", json!({"error": -25204})),
    ] {
        let fake = app();
        let session = window(&fake);
        let facts = [session.describe(0).unwrap()];
        fake.0.lock()["nodes"][2]["parameterized"] = parameterized;
        change(&fake, 2, "AXRole", json!(role));
        assert_eq!(refused(&fake), Some(UNAVAILABLE), "{role}");
        assert!(session.describe(0).is_err() && session.check(&[0], &facts, 0).is_err());
        // The web content is beside this control, so only the check of the whole window finds it.
        assert!(session.describe(1).is_ok());
    }
}

#[test]
fn a_control_that_cannot_be_used_is_left_out() {
    let left = |name: &str, value: Value| {
        let fake = app();
        change(&fake, PASSWORD, name, value);
        open(fake, 7).map(|mut found| found.remove(0).count())
    };
    for (name, value) in [
        ("AXEnabled", json!(false)),
        ("AXEnabled", json!({"error": -25212})),
        ("AXSize", json!({"size": [0, 20]})),
        ("AXPosition", json!({"point": [900, 900]})),
        ("AXPosition", json!({"error": -25205})),
        ("AXSubrole", json!("AXOther")),
        ("AXRole", json!("AXButton")),
    ] {
        assert_eq!(left(name, value.clone()), Ok(2), "{name} {value}");
    }
    assert_eq!(left("AXPosition", json!({"error": -25204})), Err(UNAVAILABLE));
    assert_eq!(left("AXEnabled", json!({"error": -25211})), Err(FieldError::AccessibilityRequired));
    // Text that the application protects is not shown text.
    let fake = app();
    change(&fake, NAME, "AXProtectedContent", json!(true));
    assert_eq!(window(&fake).count(), 2);
    fake.0.lock()["nodes"][SHOWN]["settable"] = json!({"AXValue": false, "AXSelectedText": true});
    assert_eq!(window(&fake).count(), 1);
}

#[test]
fn a_window_that_changed_refuses_every_use() {
    type Change = fn(&Fake);
    let changes: [Change; 9] = [
        |fake| fake.0.lock()["trusted"] = json!(false),
        |fake| fake.0.lock()["identity"][2] = json!(7),
        |fake| fake.0.lock()["identity"] = Value::Null,
        |fake| fake.0.lock()["identity"][0] = json!("/Applications/Google Chrome.app/Contents/MacOS/x"),
        |fake| change(fake, 0, "AXFrontmost", json!(false)),
        |fake| change(fake, 0, "AXFocusedWindow", json!({"node": 2})),
        |fake| change(fake, WINDOW, "AXRole", json!("AXSheet")),
        |fake| change(fake, WINDOW, "AXMinimized", json!(true)),
        |fake| fake.0.lock()["nodes"][NAME]["pid"] = json!(8),
    ];
    for (place, apply) in changes.iter().enumerate() {
        let fake = app();
        let session = window(&fake);
        apply(&fake);
        assert!(session.describe(0).is_err() && session.prepare(0, "x").is_err(), "{place}");
        assert!(session.write(0, "x", OK).is_err(), "{place}");
        // A later process with the same number has its own fields.
        assert_eq!(refused(&fake).is_none(), place == 1, "{place}");
    }
    // The old object of a replaced control still names its parent, but the window no longer has it.
    let fake = app();
    let session = window(&fake);
    let facts = [session.describe(0).unwrap()];
    fake.0.lock()["nodes"][2]["children"] = json!([]);
    assert!(session.describe(0).is_ok() && session.check(&[0], &facts, 0).is_err());
    // Parents that form a circle end the search.
    change(&fake, 2, "AXParent", json!({"node": NAME}));
    assert!(session.describe(0).is_err());
}

#[test]
fn a_large_window_is_refused() {
    let many = |controls: usize, others: usize| {
        let fake = app();
        {
            let mut state = fake.0.lock();
            let field = state["nodes"][NAME].clone();
            let nodes = state["nodes"].as_array_mut().unwrap();
            nodes.resize(6 + controls + others, field);
            for node in &mut nodes[6 + controls..] {
                node["attributes"]["AXRole"] = "AXImage".into();
            }
            let children: Vec<usize> = (6..nodes.len()).collect();
            nodes[WINDOW]["children"] = json!(children);
            for (place, node) in (6..6 + controls).enumerate() {
                nodes[node]["attributes"]["AXPosition"] = json!({"point": [0, 100 * place]});
            }
            let places = (0..controls).map(|place| json!({"at": [50, 100 * place + 10], "node": 6 + place}));
            state["screen"] = places.collect();
        }
        open(fake, 7).map(|mut found| found.remove(0).count())
    };
    assert_eq!((many(128, 0), many(129, 0)), (Ok(128), Err(UNAVAILABLE)));
    assert_eq!((many(1, 510), many(1, 511)), (Ok(1), Err(UNAVAILABLE)));
}

#[test]
fn browsers_are_known_by_their_program_and_bundle() {
    for (path, browser) in [
        ("/Applications/Safari.app/Contents/MacOS/Safari", true),
        ("/Applications/Google Chrome.app/Contents/Frameworks/X.app/Contents/MacOS/X", true),
        ("/tmp/Google Chrome Beta", true),
        ("/Applications/ARC.APP/Contents/MacOS/x", true),
        ("/Applications/Archive.app/Contents/MacOS/Archive", false),
        ("/Users/firefox/Example.app/Contents/MacOS/Example", false),
        ("/Applications/Zendesk.app/Contents/MacOS/zendesk", false),
    ] {
        assert_eq!(is_browser(Path::new(path)), browser, "{path}");
    }
}

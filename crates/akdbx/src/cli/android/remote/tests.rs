use super::*;
use crate::android_remote::Assistance;
use crate::cli::commands;
use crate::cli::request::{Call, RequestError};
use crate::testing::private_folder;
use std::cell::RefCell;

const CODE: &str = "0123456789abcdef0123456789abcdef";
const REF: &str = "abcdef-1";

/// A broker with a phone that answers each request at once.
struct Lab {
    room: RefCell<Assistance>,
    session: String,
    result: &'static str,
    /// The requests that the phone got.
    seen: RefCell<Vec<Value>>,
}

fn object(value: Value) -> Object {
    let Value::Object(object) = value else { panic!("not an object") };
    object
}

impl Lab {
    fn new(result: &'static str) -> Self {
        let mut room = Assistance::default();
        let started = room.phone(&object(json!({"kind": "remote-start", "whole": true})), 0.0);
        let session = started["session"].as_str().unwrap().to_owned();
        Lab { room: room.into(), session, result, seen: RefCell::default() }
    }

    /// The answer of a command and the values that the phone got.
    fn run(&self, words: &[&str], folder: &Path, input: &str) -> (Result<Value, String>, Vec<Value>) {
        let args = commands::parser()
            .parse(["android", "remote", CODE].iter().chain(words).map(Into::into))
            .unwrap_or_else(|exit| panic!("{}", exit.error));
        let answer = act(&args, self, Some(folder.join("akdbx").join("remote")), &mut input.as_bytes());
        (answer.map_err(|error| error.to_string()), self.seen.take())
    }
}

impl Requests for Lab {
    fn call(&self, payload: Object, _call: Call<'_>) -> Result<Object, RequestError> {
        assert_eq!((&payload["action"], &payload["device"]), (&json!("android-remote"), &json!(CODE)));
        let mut room = self.room.borrow_mut();
        let answer = room.control(&payload, 0.0);
        let mut phone = |request: Value| room.phone(&object(request), 0.0);
        let request = phone(json!({"kind": "remote-next", "session": self.session}))["request"].take();
        if request.is_object() {
            let sent = phone(json!({"kind": "remote-result", "session": self.session, "id": request["id"],
                                    "result": self.result, "screen": screen(),
                                    "apps": [{"package": "org.example.maps", "name": "Maps"}]}));
            assert_eq!(sent["ok"], true);
            self.seen.borrow_mut().push(request);
        }
        Ok(object(answer))
    }
}

fn screen() -> Value {
    // A picture whose text needs more than one part.
    let image = [b"\xff\xd8\xff".as_slice(), &[7; 60_000]].concat();
    json!({"app": "org.example.mail", "width": 720, "height": 1600, "truncated": false, "elements": [],
           "image": BASE64_STANDARD.encode(image)})
}

#[test]
fn each_action_sends_its_values_to_the_phone() {
    let (_keep, folder) = private_folder();
    let lab = Lab::new("performed");
    let long = "x".repeat(4000);
    for (words, value, reference, text) in [
        (&["tap", REF][..], None, Some(REF), None),
        (&["tap", REF, "anyway"], Some("anyway"), Some(REF), None),
        (&["enter", REF, "anyway"], Some("anyway"), Some(REF), None),
        (&["scroll", REF, "forward"], Some("forward"), Some(REF), None),
        (&["type", REF, "Hello"], None, Some(REF), Some("Hello")),
        (&["type", REF, "", "anyway"], Some("anyway"), Some(REF), Some("")),
        (&["add", REF, "-h", "anyway"], Some("anyway"), Some(REF), Some("-h")),
        (&["type", REF, &long], None, Some(REF), Some(&long)),
        (&["type", "--", REF, "--help"], None, Some(REF), Some("--help")),
        (&["type", REF, "--", "--"], None, Some(REF), Some("--")),
        (&["type", REF, "-"], None, Some(REF), Some("-private \"\u{e9}\u{4e2d}\nline 2\n")),
        (&["back"], None, None, None),
        (&["home"], None, None, None),
        (&["open", "org.example.maps"], Some("org.example.maps"), None, None),
    ] {
        let (answer, seen) = lab.run(words, &folder, "\u{feff}-private \"\u{e9}\u{4e2d}\nline 2\n\r\n");
        let id = seen[0]["id"].clone();
        assert_eq!(answer.unwrap(), json!({"ok": true, "id": id, "state": "performed"}));
        assert_eq!(seen, [json!({"id": id, "op": words[0], "value": value, "ref": reference, "text": text})]);
        let (status, seen) = lab.run(&["status", id.as_str().unwrap()], &folder, "");
        assert_eq!((status.unwrap(), seen.len()), (json!({"ok": true, "id": id, "state": "performed"}), 0));
    }
    let status = lab.run(&["status"], &folder, "").0.unwrap();
    let expected =
        json!({"ok": true, "online": true, "whole_device": true, "busy": false, "seconds_left": 3600});
    assert_eq!(status.to_string(), expected.to_string());
}

#[test]
fn a_wrong_command_reaches_no_phone() {
    let (_keep, folder) = private_folder();
    let lab = Lab::new("performed");
    let longer = "x".repeat(4001);
    for words in [
        &["tap"][..],
        &["tap", "Next"],
        &["tap", REF, "now"],
        &["scroll", REF],
        &["scroll", REF, "down"],
        &["view", "screen.jpg"],
        &["type", REF],
        &["type", REF, "Hello", "now"],
        &["type", REF, &longer],
        &["add", REF, "a", "anyway", "b"],
        &["enter"],
        &["home", REF],
        &["open"],
        &["open", "Maps app"],
        &["status", "1", "2"],
    ] {
        assert_eq!(lab.run(words, &folder, ""), (Err(USAGE.to_owned()), vec![]));
    }
    assert_eq!(lab.run(&["status", "1"], &folder, "").0, Err("no request with this ID".to_owned()));
    let parse = |words: &[&str]| commands::parser().parse(words.iter().map(Into::into));
    assert!(parse(&["android", "remote", CODE, "press"]).is_err());
    let args =
        parse(&["android", "remote", "ABCD-EFGH", "view"]).unwrap_or_else(|exit| panic!("{}", exit.error));
    let refused = act(&args, &lab, None, &mut io::empty()).unwrap_err();
    assert_eq!(refused.to_string(), NOT_A_CODE);
    let text = [b"\xff".as_slice(), b"\xef\xbb\xbf"]
        .map(|mut text| read_text(&mut text).map_err(|error| error.to_string()));
    assert_eq!(text, [Err("the text must be UTF-8".to_owned()), Ok(String::new())]);
}

#[test]
fn a_view_replaces_the_picture_of_the_last_one() {
    let (_keep, folder) = private_folder();
    let lab = Lab::new("performed");
    let pictures = folder.join("akdbx").join("remote");
    let file = pictures.join(format!("{CODE}.jpg"));
    for _ in 0..2 {
        let (answer, seen) = lab.run(&["view"], &folder, "");
        let expected = json!({"ok": true, "id": seen[0]["id"], "state": "performed", "image": file.to_str(),
                              "app": "org.example.mail", "width": 720, "height": 1600, "truncated": false,
                              "elements": []});
        assert_eq!(answer.unwrap().to_string(), expected.to_string());
        let sent = BASE64_STANDARD.decode(screen()["image"].as_str().unwrap()).unwrap();
        assert!(std::fs::read(&file).unwrap() == sent);
        assert_eq!(std::fs::read_dir(&pictures).unwrap().count(), 1);
        std::fs::write(&file, "old").unwrap();
    }
    let (apps, _) = lab.run(&["apps"], &folder, "");
    assert_eq!(apps.unwrap()["apps"], json!([{"package": "org.example.maps", "name": "Maps"}]));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // As on a disk that keeps no file modes.
        std::fs::set_permissions(&pictures, PermissionsExt::from_mode(0o755)).unwrap();
        let refused = lab.run(&["view"], &folder, "").0.unwrap_err();
        assert!(refused.starts_with(pictures.to_str().unwrap()), "{refused}");
        assert_eq!(std::fs::read(&file).unwrap(), b"old");
    }
}

#[test]
fn each_other_state_says_what_to_do() {
    let (_keep, folder) = private_folder();
    for (result, words, is_done, text) in [
        ("unseen", &["add", REF, "Hello"][..], true, "View the screen before you type again"),
        ("unavailable", &["open", "com.android.settings"], false, "are not in the session"),
        ("unavailable", &["tap", REF], false, "the screen changed"),
        ("paused", &["view"], false, "a screen outside the session"),
        ("protected", &["view"], false, "does not allow pictures"),
    ] {
        let (answer, _) = Lab::new(result).run(words, &folder, "");
        let answer = answer.unwrap();
        assert_eq!((&answer["ok"], &answer["state"]), (&json!(is_done), &json!(result)));
        let shown = answer[if is_done { "note" } else { "error" }].as_str().unwrap();
        assert!(shown.contains(text), "{shown}");
        assert_eq!(answer.as_object().unwrap().len(), 4);
    }
}

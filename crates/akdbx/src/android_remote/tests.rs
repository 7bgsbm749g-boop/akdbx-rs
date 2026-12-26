use super::*;

const NEXT: &str = "remote-next";

fn object(value: Value) -> Object {
    let Value::Object(object) = value else { panic!("not an object") };
    object
}

impl Assistance {
    #[track_caller]
    fn ask(&mut self, request: Value, now: u32) -> Value {
        self.control(&object(request), now.into())
    }

    #[track_caller]
    fn call(&mut self, request: Value, now: u32) -> Value {
        self.phone(&object(request), now.into())
    }

    fn begin(&mut self, is_whole: bool, now: u32) -> String {
        let answer = self.call(json!({"kind": "remote-start", "whole": is_whole}), now);
        assert_eq!(answer["seconds"], 3600);
        answer["session"].as_str().unwrap().to_owned()
    }

    fn state(&mut self, id: &str, now: u32) -> String {
        self.ask(json!({"op": "status", "value": id}), now)["state"].as_str().unwrap().to_owned()
    }

    fn is_online(&mut self, now: u32) -> bool {
        self.ask(json!({"op": "status"}), now)["online"] == true
    }

    fn scroll(&mut self, now: u32) -> Option<String> {
        let answer = self.ask(json!({"op": "scroll", "value": "back", "ref": "abcdef-1"}), now);
        answer["id"].as_str().map(str::to_owned)
    }

    /// Take the request, and answer it with these fields.
    fn answer(&mut self, session: &str, op: &str, more: Value) -> String {
        let id = self.ask(json!({"op": op}), 0)["id"].as_str().unwrap().to_owned();
        assert_eq!(self.call(json!({"kind": NEXT, "session": session}), 0)["request"]["id"], id);
        let mut result = object(json!({"kind": "remote-result", "session": session, "id": id,
                                       "result": "performed"}));
        result.extend(object(more));
        assert_eq!(self.phone(&result, 1.0), json!({"ok": true}));
        id
    }
}

fn element(changes: Value) -> Value {
    let mut element =
        object(json!({"text": "x", "box": [0, 0, 1, 1], "tap": true, "scroll": false, "type": false,
                                    "empty": false, "cut": false}));
    element.extend(object(changes));
    element.into()
}

fn screen(changes: Value) -> Value {
    let mut screen = object(json!({
        "app": "org.example.mail", "width": 720, "height": 1600, "truncated": false,
        "image": BASE64_STANDARD.encode(b"\xff\xd8\xff rest"),
        "elements": [element(json!({"text": "Next \"\u{e9}\u{4e2d}", "box": [1, 2, 30, 4096]})),
                     element(json!({"text": "\u{4e2d}".repeat(4000), "type": true, "cut": true}))],
    }));
    screen.extend(object(changes));
    screen.into()
}

#[test]
fn a_screen_reaches_the_command_line_once_and_with_its_references() {
    let mut room = Assistance::default();
    let session = room.begin(false, 0);
    let sent = screen(json!({"more": 1}));
    let id = room.answer(&session, "view", json!({"screen": sent}));
    assert_eq!(room.state(&id, 1), "performed");
    let (mut text, mut part) = (String::new(), 0);
    loop {
        let answer = room.ask(json!({"op": "screen", "value": id, "part": part}), 1);
        let data = answer["data"].as_str().unwrap();
        assert!(data.is_ascii() && data.len() <= PART);
        text.push_str(data);
        part += 1;
        if part == answer["parts"] {
            break;
        }
    }
    assert!(part > 1);
    let mut expected = screen(json!({}));
    for (index, element) in expected["elements"].as_array_mut().unwrap().iter_mut().enumerate() {
        element["ref"] = format!("{}-{}", &id[..6], index + 1).into();
    }
    assert_eq!(serde_json::from_str::<Value>(&text).unwrap(), expected);
    let gone = room.ask(json!({"op": "screen", "value": id, "part": 0}), 1);
    assert_eq!(gone["error"], "the screen is no longer available; view it again");
}

#[test]
fn a_screen_that_nobody_reads_ends() {
    let mut room = Assistance::default();
    let session = room.begin(false, 0);
    let is_there = |room: &mut Assistance, id: &str, now| {
        room.call(json!({"kind": NEXT, "session": session}), now);
        room.ask(json!({"op": "screen", "value": id, "part": 0}), now)["ok"] == true
    };
    let id = room.answer(&session, "view", json!({"screen": screen(json!({}))}));
    for part in [json!(null), json!(-1), json!(1.0), json!(99), json!(true)] {
        assert_eq!(room.ask(json!({"op": "screen", "value": id, "part": part}), 1)["ok"], false);
    }
    assert!(is_there(&mut room, &id, 25) && is_there(&mut room, &id, 50));
    assert!(!is_there(&mut room, &id, 61));
}

#[test]
fn a_malformed_screen_counts_as_none() {
    let long = |characters, takes_text: bool| json!({"elements": [element(json!({"text": "x".repeat(characters), "type": takes_text}))]});
    let area = |area: Value| json!({"elements": [element(json!({"box": area}))]});
    let many = |count| json!({"elements": vec![element(json!({})); count]});
    let image = |size: usize| json!({"image": BASE64_STANDARD.encode([b"\xff\xd8\xff".as_slice(), &vec![0; size - 3]].concat())});
    let accepts = |changes: Value| {
        let mut room = Assistance::default();
        let session = room.begin(false, 0);
        let id = room.answer(&session, "view", json!({"screen": screen(changes)}));
        let state = room.state(&id, 1);
        let is_there = room.ask(json!({"op": "screen", "value": id, "part": 0}), 1)["ok"] == true;
        assert_eq!(is_there, state == "performed");
        assert!(is_there || state == "unavailable");
        is_there
    };
    for right in [json!({}), long(200, false), long(4000, true), many(300), image(MAX_IMAGE)] {
        assert!(accepts(right));
    }
    for wrong in [
        json!({"image": BASE64_STANDARD.encode("<html>")}),
        json!({"image": "?"}),
        json!({"image": null}),
        image(MAX_IMAGE + 1),
        json!({"width": 0}),
        json!({"height": 4097}),
        json!({"width": 720.0}),
        json!({"truncated": "no"}),
        json!({"app": "Mail app"}),
        json!({"elements": null}),
        json!({"elements": [{}]}),
        json!({"elements": [element(json!({"type": 1}))]}),
        json!({"elements": [element(json!({"cut": null}))]}),
        json!({"elements": [element(json!({"text": 1}))]}),
        long(201, false),
        long(4001, true),
        area(json!([0, 0, 1])),
        area(json!([0, 0, 1, 4097])),
        area(json!([0, 0, 1, -1])),
        many(301),
    ] {
        assert!(!accepts(wrong.clone()), "{wrong}");
    }
}

#[test]
fn a_malformed_list_of_apps_counts_as_none() {
    let app = |package: &str, name: Value| json!({"package": package, "name": name});
    let accepts = |apps: Value| {
        let mut room = Assistance::default();
        let session = room.begin(true, 0);
        let id = room.answer(&session, "apps", json!({"apps": apps}));
        room.state(&id, 1) == "performed"
    };
    let longest = app(&"x".repeat(255), "\u{4e2d}".repeat(100).into());
    assert!(accepts(json!([])) && accepts(json!(vec![longest; 1000])));
    for wrong in [
        json!(null),
        json!([{}]),
        json!([app("a/b", "x".into())]),
        json!([app("", "x".into())]),
        json!([app(&"x".repeat(256), "x".into())]),
        json!([app("a.b", "x".repeat(101).into())]),
        json!([app("a.b", json!(1))]),
        json!(vec![app("a.b", "x".into()); 1001]),
    ] {
        assert!(!accepts(wrong));
    }
}

#[test]
fn each_action_takes_only_its_own_values() {
    let accepts = |request: Value| {
        let mut room = Assistance::default();
        room.begin(true, 0);
        let answer = room.ask(request, 0);
        assert!(answer["ok"] == true || answer["error"] == USAGE);
        answer["ok"] == true
    };
    let reference = "0a1b2c-300";
    let (long, longer) = ("\u{4e2d}".repeat(4000), "x".repeat(4001));
    for right in [
        json!({"op": "view"}),
        json!({"op": "home", "value": null, "ref": null, "text": null}),
        json!({"op": "open", "value": "org.example_1.Maps"}),
        json!({"op": "scroll", "value": "forward", "ref": reference}),
        json!({"op": "tap", "ref": reference}),
        json!({"op": "enter", "ref": reference, "value": "anyway"}),
        json!({"op": "type", "ref": reference, "text": long}),
        json!({"op": "add", "ref": reference, "text": "", "value": "anyway"}),
    ] {
        assert!(accepts(right.clone()), "{right}");
    }
    for wrong in [
        json!({}),
        json!({"op": 1}),
        json!({"op": "press"}),
        json!({"op": "view", "value": "x"}),
        json!({"op": "back", "ref": reference}),
        json!({"op": "apps", "text": "x"}),
        json!({"op": "open"}),
        json!({"op": "open", "value": "a b"}),
        json!({"op": "open", "value": "a", "ref": reference}),
        json!({"op": "scroll", "value": "down", "ref": reference}),
        json!({"op": "scroll", "value": "back"}),
        json!({"op": "tap", "ref": reference, "text": "x"}),
        json!({"op": "tap", "ref": reference, "value": "now"}),
        json!({"op": "type", "ref": reference}),
        json!({"op": "type", "ref": reference, "text": longer}),
        json!({"op": "type", "ref": reference, "text": 1}),
    ] {
        assert!(!accepts(wrong.clone()), "{wrong}");
    }
    for wrong in
        ["", "abcdef", "abcde-1", "abcdeg-1", "ABCDEF-1", "abcdef-0", "abcdef-01", "abcdef-1000", "abcdef-"]
    {
        assert!(!accepts(json!({"op": "tap", "ref": wrong})), "{wrong}");
    }
}

#[test]
fn a_request_without_a_result_ends_as_expired_or_uncertain() {
    let mut room = Assistance::default();
    let session = room.begin(false, 0);
    // The phone never took the first request. It took the second one and gave no result.
    let first = room.scroll(0).unwrap();
    assert_eq!(room.scroll(1), None);
    assert_eq!((room.state(&first, 29), room.state(&first, 30)), ("pending".into(), "expired".into()));
    assert_eq!(room.call(json!({"kind": NEXT, "session": session}), 30), json!({"ok": false}));
    let session = room.begin(false, 30);
    let poll = json!({"kind": NEXT, "session": session});
    let second = room.scroll(30).unwrap();
    let request = json!({"id": second, "op": "scroll", "value": "back", "ref": "abcdef-1", "text": null});
    assert_eq!(room.call(poll.clone(), 31)["request"], request);
    assert_eq!(room.call(poll.clone(), 50)["request"], request);
    assert_eq!((room.state(&second, 59), room.state(&second, 60)), ("pending".into(), "uncertain".into()));
    // A late or repeated result neither ends the session nor changes the state.
    let result = |id: &str, result: &str| json!({"kind": "remote-result", "session": session, "id": id, "result": result});
    assert_eq!(room.call(result(&second, "performed"), 61), json!({"ok": true}));
    assert_eq!(room.state(&second, 61), "uncertain");
    let third = room.scroll(61).unwrap();
    for (id, name) in
        [("0", "performed"), (third.as_str(), "pending"), (third.as_str(), "expired"), (third.as_str(), "x")]
    {
        assert_eq!(room.call(result(id, name), 61), json!({"ok": false}));
    }
    assert_eq!(room.call(result(&third, "unseen"), 61), json!({"ok": true}));
    assert_eq!(room.call(result(&third, "performed"), 61), json!({"ok": true}));
    assert_eq!(room.state(&third, 61), "unseen");
}

#[test]
fn a_session_ends_with_its_phone_and_at_its_limit() {
    let mut room = Assistance::default();
    let session = room.begin(true, 0);
    let status = room.ask(json!({"op": "status"}), 1);
    let expected =
        json!({"ok": true, "online": true, "whole_device": true, "busy": false, "seconds_left": 3599});
    assert_eq!(status, expected);
    // A silent phone loses its session.
    assert!(room.is_online(29) && !room.is_online(30));
    let poll = |session: &str| json!({"kind": NEXT, "session": session});
    assert_eq!(room.call(poll(&session), 30), json!({"ok": false}));
    let session = room.begin(false, 100);
    for now in (100..3700).step_by(20) {
        assert_eq!(room.call(poll(&session), now), json!({"ok": true, "request": null}));
    }
    assert_eq!(room.call(poll(&session), 3700), json!({"ok": false}));
    let session = room.begin(false, 4000);
    let waiting = room.scroll(4000).unwrap();
    assert_eq!(room.call(json!({"kind": "remote-stop", "session": session}), 4000), json!({"ok": true}));
    assert_eq!((room.state(&waiting, 4000).as_str(), room.is_online(4000)), ("expired", false));
    let refused = room.ask(json!({"op": "view"}), 4000);
    assert_eq!(refused["error"], "no session: ask the user to start one in AKDBX Remote and allow it");
}

#[test]
fn a_session_for_one_app_does_not_leave_it() {
    let mut room = Assistance::default();
    room.begin(false, 0);
    for request in
        [json!({"op": "home"}), json!({"op": "apps"}), json!({"op": "open", "value": "org.example.maps"})]
    {
        assert!(room.ask(request, 0)["error"].as_str().unwrap().starts_with("the user allowed one app"));
    }
    assert_eq!(room.ask(json!({"op": "back"}), 0)["ok"], true);
}

#[test]
fn only_a_phone_that_took_a_view_may_send_a_large_body() {
    let mut room = Assistance::default();
    let poll = json!({"kind": NEXT, "session": room.begin(true, 0)});
    for (op, is_large) in [("view", true), ("apps", true), ("back", false)] {
        room.begin(true, 0);
        let poll = json!({"kind": NEXT, "session": room.session.as_ref().unwrap().id});
        assert!(!room.awaits_screen(0.0));
        room.ask(json!({"op": op}), 0);
        assert!(!room.awaits_screen(0.0));
        room.call(poll, 0);
        assert_eq!((room.awaits_screen(29.0), room.awaits_screen(30.0)), (is_large, false));
    }
    assert_eq!(room.call(poll, 0), json!({"ok": false}));
}

#[test]
fn only_the_last_receipts_stay() {
    let mut room = Assistance::default();
    let ids: Vec<String> = (0..70)
        .map(|now| {
            room.begin(false, now);
            room.scroll(now).unwrap()
        })
        .collect();
    let unknown = room.ask(json!({"op": "status", "value": ids[5]}), 69);
    assert_eq!(unknown["error"], "no request with this ID");
    assert_eq!((room.state(&ids[6], 69), room.state(&ids[69], 69)), ("expired".into(), "pending".into()));
}

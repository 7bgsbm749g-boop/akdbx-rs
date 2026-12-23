//! The helper's answers. Only expected facts of the expected types go further.

use super::{AndroidError, CHROME_PACKAGE, GMS_PACKAGE, MALFORMED, Result, clip, is_integer, refuse};
use crate::json::{Object, Value, json};

/// Google's app signing key: Chrome and the Play Store use it, and Google Play services rotated from it (its
/// signing lineage starts with this key).
pub(super) const GOOGLE_SIGNER: &str = "F0FD6C5B410F25CB25C3B53346C8972FAE30F8EE7411DF910480AD6B2D60DB83";
pub(super) const CHROME_ACTIVITIES: [&str; 2] = [
    "com.android.chrome/org.chromium.chrome.browser.ChromeTabbedActivity",
    "com.android.chrome/org.chromium.chrome.browser.customtabs.CustomTabActivity",
];
pub(super) const GMS_SIGN_IN_ACTIVITY: &str =
    "com.google.android.gms/.auth.uiflows.minutemaid.MinuteMaidActivity";

#[derive(Clone, Copy)]
enum Kind {
    Integer,
    Text,
    TextOrNull,
    Flag,
    List,
}

impl Kind {
    fn accepts(self, value: &Value) -> bool {
        match self {
            Kind::Integer => is_integer(value),
            Kind::Text => value.is_string(),
            Kind::TextOrNull => value.is_string() || value.is_null(),
            Kind::Flag => value.is_boolean(),
            Kind::List => value.is_array(),
        }
    }
}

const FIELD_KEYS: [(&str, Kind); 16] = [
    ("window_id", Kind::Integer),
    ("node_id", Kind::Text),
    ("class", Kind::Text),
    ("view_id", Kind::TextOrNull),
    ("package", Kind::Text),
    ("hint", Kind::TextOrNull),
    ("label", Kind::TextOrNull),
    ("password", Kind::Flag),
    ("editable", Kind::Flag),
    ("enabled", Kind::Flag),
    ("visible", Kind::Flag),
    ("focused", Kind::Flag),
    ("has_text", Kind::Flag),
    ("input_type", Kind::Integer),
    ("bounds", Kind::List),
    ("web", Kind::Flag),
];

const CONTEXT_KEYS: [(&str, Kind); 14] = [
    ("address_bar", Kind::TextOrNull),
    ("boot_id", Kind::Text),
    ("sdk", Kind::Integer),
    ("speak_password", Kind::Flag),
    ("window_id", Kind::Integer),
    ("window_title", Kind::TextOrNull),
    ("package", Kind::Text),
    ("activity", Kind::Text),
    ("task_id", Kind::Integer),
    ("user_id", Kind::Integer),
    ("signers", Kind::List),
    ("signer_lineage", Kind::List),
    ("debuggable", Kind::Flag),
    ("system_app", Kind::Flag),
];

fn checked(value: Option<&Value>, keys: &[(&str, Kind)]) -> Result<Object> {
    let value = value.and_then(Value::as_object).ok_or(MALFORMED)?;
    let item = |(key, kind): &(&str, Kind)| {
        let item = value.get(*key).filter(|item| kind.accepts(item)).ok_or(MALFORMED)?;
        let item = item.as_str().map_or_else(|| item.clone(), |text| json!(clip(text)));
        Ok(((*key).to_owned(), item))
    };
    keys.iter().map(item).collect()
}

fn text(object: &Object, key: &str) -> Option<String> {
    object.get(key).and_then(Value::as_str).map(str::to_owned)
}

fn flag(object: &Object, key: &str) -> bool {
    object.get(key).and_then(Value::as_bool).unwrap_or(false)
}

/// An accessibility node ID.
pub(super) fn is_node_id(text: &str) -> bool {
    let digits = text.strip_prefix('-').unwrap_or(text);
    (1..=20).contains(&digits.len()) && digits.bytes().all(|c| c.is_ascii_digit())
}

/// One field of the focused window.
#[derive(Clone, Debug)]
pub(super) struct Field {
    /// All facts, as the helper compares them again before a fill.
    pub facts: Object,
    pub node_id: String,
    pub package: String,
    pub password: bool,
    pub enabled: bool,
    pub visible: bool,
    pub web: bool,
    pub in_frame: bool,
}

impl Field {
    pub fn parse(value: &Value) -> Result<Field> {
        let mut facts = checked(Some(value), &FIELD_KEYS)?;
        if let Some(in_frame) = value.get("in_frame") {
            facts.insert(
                "in_frame".into(),
                Some(in_frame).filter(|flag| flag.is_boolean()).ok_or(MALFORMED)?.clone(),
            );
        }
        let node_id = text(&facts, "node_id").filter(|id| is_node_id(id)).ok_or(MALFORMED)?;
        let bounds = facts["bounds"].as_array().filter(|bounds| bounds.len() == 4);
        if !bounds.is_some_and(|bounds| bounds.iter().all(is_integer)) {
            return refuse(MALFORMED);
        }
        Ok(Field {
            node_id,
            package: text(&facts, "package").ok_or(MALFORMED)?,
            password: flag(&facts, "password"),
            enabled: flag(&facts, "enabled"),
            visible: flag(&facts, "visible"),
            web: flag(&facts, "web"),
            in_frame: flag(&facts, "in_frame"),
            facts,
        })
    }

    pub fn parse_all(value: Option<&Value>, most: usize) -> Result<Vec<Field>> {
        let fields =
            value.and_then(Value::as_array).filter(|fields| fields.len() <= most).ok_or(MALFORMED)?;
        fields.iter().map(Field::parse).collect()
    }

    /// What `android inspect` shows of the field.
    pub fn shown(&self) -> Value {
        const SHOWN: [&str; 12] = [
            "class", "view_id", "hint", "label", "password", "editable", "enabled", "visible", "focused",
            "has_text", "bounds", "web",
        ];
        let mut shown = Object::new();
        shown.insert("field".into(), json!(self.node_id));
        shown.insert("kind".into(), json!("app"));
        for key in SHOWN.into_iter().chain(["in_frame"]) {
            if let Some(value) = self.facts.get(key) {
                shown.insert(key.into(), value.clone());
            }
        }
        Value::Object(shown)
    }
}

/// The focused app and window of a device.
#[derive(Clone, Debug)]
pub(super) struct Context {
    /// All facts, as the helper compares them again before a fill.
    pub facts: Object,
    pub boot_id: String,
    pub package: String,
    pub activity: String,
    /// The app's current signing certificate, as upper-case hex of its SHA-256.
    pub signer: String,
    /// The app's first signing certificate: later ones are rotated from it.
    pub first_signer: String,
    pub address_bar: Option<String>,
    pub window_title: Option<String>,
    pub speak_password: bool,
}

impl Context {
    fn parse(value: Option<&Value>) -> Result<Context> {
        let facts = checked(value, &CONTEXT_KEYS)?;
        let signers = |key: &str| -> Result<Vec<&str>> {
            let list =
                facts[key].as_array().filter(|list| (1..=16).contains(&list.len())).ok_or(MALFORMED)?;
            let hex = |c: u8| c.is_ascii_digit() || (b'A'..=b'F').contains(&c);
            let signer =
                |item: &'_ Value| item.as_str().is_some_and(|text| text.len() == 64 && text.bytes().all(hex));
            if list.iter().all(signer) {
                Ok(list.iter().filter_map(Value::as_str).collect())
            } else {
                refuse(MALFORMED)
            }
        };
        let (current, lineage) = (signers("signers")?, signers("signer_lineage")?);
        let ([signer], [first, ..]) = (&current[..], &lineage[..]) else { return refuse(MALFORMED) };
        if lineage.last() != Some(signer) {
            return refuse(MALFORMED);
        }
        let required = |key| text(&facts, key).ok_or(AndroidError::from(MALFORMED));
        Ok(Context {
            boot_id: required("boot_id")?,
            package: required("package")?,
            activity: required("activity")?,
            signer: (*signer).to_owned(),
            first_signer: (*first).to_owned(),
            address_bar: text(&facts, "address_bar"),
            window_title: text(&facts, "window_title"),
            speak_password: flag(&facts, "speak_password"),
            facts,
        })
    }

    /// The context of an answer that the helper did not refuse.
    pub fn of(answer: &Object) -> Result<Context> {
        if answer.get("ok") != Some(&json!(true)) {
            let error =
                answer.get("error").and_then(Value::as_str).map(clip).filter(|error| !error.is_empty());
            return refuse(format!("device refused: {}", error.unwrap_or("unknown")));
        }
        Context::parse(answer.get("context"))
    }

    pub fn fact(&self, key: &str) -> &Value {
        self.facts.get(key).unwrap_or(&Value::Null)
    }

    /// Whether another answer names the same app, signer, activity, task and boot.
    pub fn same_app(&self, other: &Context) -> bool {
        ["package", "signers", "activity", "task_id", "boot_id"]
            .iter()
            .all(|key| self.fact(key) == other.fact(key))
    }

    pub fn is_google(&self) -> bool {
        self.first_signer == GOOGLE_SIGNER
    }

    /// Google's Chrome with a tab or Custom Tab in front.
    pub fn is_chrome(&self) -> bool {
        self.package == CHROME_PACKAGE
            && self.is_google()
            && CHROME_ACTIVITIES.contains(&self.activity.as_str())
    }

    /// The window of Google's account sign-in, whoever signed the app.
    pub fn is_sign_in_window(&self) -> bool {
        self.package == GMS_PACKAGE && self.activity == GMS_SIGN_IN_ACTIVITY
    }
}

//! The text controls of the frontmost native macOS application, through the accessibility service.
//!
//! The application, its window and each control stay as the service's own objects, so every later check finds the
//! same ones or refuses. The rules work on a [`System`], and only its implementation calls the service.

use crate::native_fields::{
    Facts, FieldError, FieldSession, FieldSessions, MAX_TEXT, Result, UNAVAILABLE, require,
};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

#[cfg(target_os = "macos")]
mod system;
#[cfg(target_os = "macos")]
pub use system::{accessibility_granted, scan};

#[cfg(test)]
use crate::json::Value;
#[cfg(test)]
mod fake;
#[cfg(test)]
mod tests;

const TEXT_FIELD: &str = "AXTextField";
const TEXT_AREA: &str = "AXTextArea";
const SECURE: &str = "AXSecureTextField";
const WEB: [&str; 2] = ["AXWebArea", "AXHTMLContent"];
/// WebKit adds this parameterized attribute to the group that holds a web view. That group reports no children while
/// its web process attaches or is suspended.
const WEBKIT_HOST: &str = "AXConvertRelativeFrame";
/// The secure text field of AppKit shows the first character for each UTF-16 unit, or the second when it echoes no
/// bullets. A password for a native field has neither.
const MASKS: [u16; 2] = [0xf79a, 0x200b];
const BROWSERS: [&str; 17] = [
    "safari",
    "safari technology preview",
    "google chrome",
    "chromium",
    "microsoft edge",
    "firefox",
    "firefox developer edition",
    "brave browser",
    "opera",
    "helium",
    "arc",
    "vivaldi",
    "orion",
    "zen",
    "waterfox",
    "tor browser",
    "duckduckgo",
];
const MAX_NODES: usize = 512;
const MAX_PARENTS: usize = 32;
const MAX_CONTROLS: usize = 128;
const WALK_TIME: Duration = Duration::from_secs(3);

/// Why the accessibility service gave no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    AttributeUnsupported,
    ParameterizedUnsupported,
    NoValue,
    /// The user has not let this process use the service.
    Disabled,
    Failure,
    Other,
}

impl Status {
    /// The status of an `AXError` (AXError.h) other than success.
    pub fn from_code(code: i32) -> Self {
        match code {
            -25200 => Status::Failure,
            -25205 => Status::AttributeUnsupported,
            -25211 => Status::Disabled,
            -25212 => Status::NoValue,
            -25213 => Status::ParameterizedUnsupported,
            _ => Status::Other,
        }
    }

    fn is_absent(self) -> bool {
        matches!(self, Status::AttributeUnsupported | Status::NoValue)
    }
}

pub type Answer<T> = std::result::Result<T, Status>;

/// The value of an attribute. Text is in UTF-16 units, as the service counts it.
pub enum Attribute<N> {
    Text(Zeroizing<Vec<u16>>),
    Bool(bool),
    Integer(i64),
    Point(f64, f64),
    Size(f64, f64),
    Node(N),
    Other,
}

impl<N> Attribute<N> {
    fn is_text(&self, wanted: &str) -> bool {
        matches!(self, Attribute::Text(text) if text.iter().copied().eq(wanted.encode_utf16()))
    }

    fn holds(&self) -> bool {
        match self {
            Attribute::Text(text) => !text.is_empty(),
            Attribute::Bool(value) => *value,
            Attribute::Integer(value) => *value != 0,
            _ => true,
        }
    }
}

/// A process, told apart from a later one with the same number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub executable: PathBuf,
    pub started: (u64, u64),
}

/// The accessibility service and the process table.
pub trait System: Send {
    /// A user interface element. Two of them are equal when they are the same element of the application.
    type Node: Clone + PartialEq + Send;

    /// True when the user let this process use the service.
    fn trusted(&self) -> bool;
    /// The process with this number, if this user runs it.
    fn identity(&self, pid: i32) -> Option<Identity>;
    fn application(&self, pid: i32) -> Answer<Self::Node>;
    fn attribute(&self, node: &Self::Node, name: &'static str) -> Answer<Attribute<Self::Node>>;
    fn is_settable(&self, node: &Self::Node, name: &'static str) -> Answer<bool>;
    /// True when the element has this parameterized attribute.
    fn has_parameterized(&self, node: &Self::Node, name: &'static str) -> Answer<bool>;
    fn child_count(&self, node: &Self::Node) -> Answer<i64>;
    /// The first `count` children.
    fn children(&self, node: &Self::Node, count: usize) -> Answer<Vec<Self::Node>>;
    fn pid(&self, node: &Self::Node) -> Answer<i32>;
    /// The element that the whole desktop shows at a point.
    fn element_at(&self, x: f64, y: f64) -> Answer<Self::Node>;
    fn set_text(&self, node: &Self::Node, value: &str) -> Answer<()>;
    /// The first `length` UTF-16 units of the text.
    fn text(&self, node: &Self::Node, length: usize) -> Answer<Attribute<Self::Node>>;
}

/// True for the program of a browser, or one inside its application bundle.
pub fn is_browser(executable: &Path) -> bool {
    let bundles = executable
        .ancestors()
        .skip(1)
        .filter(|folder| folder.extension().is_some_and(|extension| extension.eq_ignore_ascii_case("app")));
    let names = executable.file_name().into_iter().chain(bundles.filter_map(Path::file_stem));
    names.map(|name| name.to_string_lossy().to_lowercase()).any(|name| {
        BROWSERS.iter().any(|browser| {
            name.strip_prefix(browser).is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
        })
    })
}

/// Why a check of one control ended.
enum Problem {
    /// The control lacks an attribute. Among the candidates of a window, such a control is left out.
    Missing,
    Refused(FieldError),
}

impl From<Status> for Problem {
    fn from(status: Status) -> Self {
        match status {
            status if status.is_absent() => Problem::Missing,
            Status::Disabled => Problem::Refused(FieldError::AccessibilityRequired),
            _ => Problem::Refused(UNAVAILABLE),
        }
    }
}

impl From<FieldError> for Problem {
    fn from(error: FieldError) -> Self {
        Problem::Refused(error)
    }
}

impl From<Problem> for FieldError {
    fn from(problem: Problem) -> Self {
        match problem {
            Problem::Missing => UNAVAILABLE,
            Problem::Refused(error) => error,
        }
    }
}

type Checked<T> = std::result::Result<T, Problem>;

/// `None` for an attribute that the element does not have.
fn optional<T>(answer: Answer<T>) -> Checked<Option<T>> {
    match answer {
        Err(status) if status.is_absent() => Ok(None),
        answer => Ok(Some(answer?)),
    }
}

fn units(text: &str) -> usize {
    text.encode_utf16().count()
}

/// The frontmost window of an application and its text controls.
struct MacFields<S: System> {
    system: S,
    pid: i32,
    identity: Identity,
    app: S::Node,
    window: S::Node,
    controls: Vec<S::Node>,
}

/// List the text controls of the focused window of a process.
pub fn open<S: System + 'static>(system: S, pid: u32) -> Result<FieldSessions> {
    if !system.trusted() {
        return Err(FieldError::AccessibilityRequired);
    }
    let pid = i32::try_from(pid).map_err(|_| UNAVAILABLE)?;
    let identity = identity(&system, pid)?;
    let app = system.application(pid).map_err(Problem::from)?;
    let Attribute::Node(window) = system.attribute(&app, "AXFocusedWindow").map_err(Problem::from)? else {
        return Err(UNAVAILABLE);
    };
    let mut fields = MacFields { system, pid, identity, app, window, controls: Vec::new() };
    fields.base()?;
    // The whole window is checked before a candidate is tested on the screen: a web view that covers a control must
    // be the reason of a refusal.
    for (node, role) in fields.walk()? {
        if role != TEXT_FIELD && role != TEXT_AREA {
            continue;
        }
        match fields.usable(&node, &role) {
            Ok(Some(_)) => fields.controls.push(node),
            Ok(None) | Err(Problem::Missing) => {}
            Err(problem) => return Err(problem.into()),
        }
        require(fields.controls.len() <= MAX_CONTROLS)?;
    }
    Ok(vec![Box::new(fields)])
}

fn identity<S: System>(system: &S, pid: i32) -> Result<Identity> {
    let identity = system.identity(pid).filter(|_| pid > 0).ok_or(UNAVAILABLE)?;
    require(!is_browser(&identity.executable))?;
    Ok(identity)
}

impl<S: System> MacFields<S> {
    fn role(&self, node: &S::Node) -> Checked<String> {
        Ok(match self.system.attribute(node, "AXRole")? {
            Attribute::Text(text) => String::from_utf16_lossy(&text),
            _ => String::new(),
        })
    }

    fn holds(&self, node: &S::Node, name: &'static str) -> Checked<bool> {
        Ok(self.system.attribute(node, name)?.holds())
    }

    fn is_web(&self, node: &S::Node, role: &str) -> Checked<bool> {
        if WEB.contains(&role) {
            return Ok(true);
        }
        if role != "AXGroup" {
            return Ok(false);
        }
        match self.system.has_parameterized(node, WEBKIT_HOST) {
            Err(Status::ParameterizedUnsupported) => Ok(false),
            answer => Ok(optional(answer)?.unwrap_or(false)),
        }
    }

    /// True when the middle of a control is what the desktop shows there. This leaves out a control that is hidden,
    /// covered, cut off or outside the screen.
    fn is_visible(&self, node: &S::Node) -> Checked<bool> {
        let position = self.system.attribute(node, "AXPosition")?;
        let size = self.system.attribute(node, "AXSize")?;
        let (Attribute::Point(x, y), Attribute::Size(width, height)) = (position, size) else {
            return Ok(false);
        };
        if width <= 0.0 || height <= 0.0 {
            return Ok(false);
        }
        match self.system.element_at(x + width / 2.0, y + height / 2.0) {
            Err(Status::NoValue | Status::Failure) => Ok(false),
            hit => Ok(hit? == *node),
        }
    }

    /// A stock text view does not say whether it is enabled. Its focus and its place are checked in any case.
    fn is_enabled(&self, node: &S::Node, role: &str) -> Checked<bool> {
        let state = optional(self.system.attribute(node, "AXEnabled"))?;
        Ok(state.map_or(role == TEXT_AREA, |state| state.holds()))
    }

    fn facts(&self, node: &S::Node, role: &str) -> Checked<Option<Facts>> {
        let subrole = optional(self.system.attribute(node, "AXSubrole"))?;
        let is = |name| subrole.as_ref().is_some_and(|subrole| subrole.is_text(name));
        let masked = role == TEXT_FIELD && is(SECURE);
        if !masked {
            let protected = optional(self.system.attribute(node, "AXProtectedContent"))?;
            if protected.is_some_and(|protected| protected.holds()) {
                return Ok(None);
            }
        }
        if subrole.is_some() && !is(SECURE) && !is("AXSearchField") {
            return Ok(None);
        }
        let writable = self.system.is_settable(node, "AXValue")?;
        // Only text in a text view that a user can select but not edit counts as shown text.
        if !writable && (role != TEXT_AREA || self.system.is_settable(node, "AXSelectedText")?) {
            return Ok(None);
        }
        let detail = String::new();
        Ok(Some(Facts { masked, readonly: !writable, multiline: role == TEXT_AREA, detail }))
    }

    /// What a control is, or `None` when it cannot be used.
    fn usable(&self, node: &S::Node, role: &str) -> Checked<Option<Facts>> {
        if !self.is_enabled(node, role)? || !self.is_visible(node)? {
            return Ok(None);
        }
        self.facts(node, role)
    }

    fn require_owner(&self, node: &S::Node) -> Checked<()> {
        Ok(require(self.system.pid(node)? == self.pid)?)
    }

    /// Every element of the window with its role. A window with web content is refused.
    fn walk(&self) -> Result<Vec<(S::Node, String)>> {
        self.walk_nodes().map_err(FieldError::from)
    }

    fn walk_nodes(&self) -> Checked<Vec<(S::Node, String)>> {
        let deadline = Instant::now() + WALK_TIME;
        let mut found = Vec::new();
        let mut pending = vec![self.window.clone()];
        while let Some(node) = pending.pop() {
            require(found.len() < MAX_NODES && Instant::now() < deadline)?;
            self.require_owner(&node)?;
            let role = self.role(&node)?;
            require(!self.is_web(&node, &role)?)?;
            found.push((node.clone(), role));
            let count = match self.system.child_count(&node) {
                Err(Status::AttributeUnsupported) => continue,
                count => usize::try_from(count?).map_err(|_| UNAVAILABLE)?,
            };
            require(count + pending.len() + found.len() <= MAX_NODES)?;
            if count > 0 {
                let children = self.system.children(&node, count)?;
                require(children.len() == count)?;
                pending.extend(children.into_iter().rev());
            }
        }
        Ok(found)
    }

    /// The same process must still be in front, with the same window.
    fn base(&self) -> Result<()> {
        if !self.system.trusted() {
            return Err(FieldError::AccessibilityRequired);
        }
        require(identity(&self.system, self.pid)? == self.identity)?;
        let holds = || -> Checked<bool> {
            Ok(self.holds(&self.app, "AXFrontmost")?
                && self.is_node(&self.app, "AXFocusedWindow", &self.window)?
                && self.system.attribute(&self.window, "AXRole")?.is_text("AXWindow")
                && !self.holds(&self.window, "AXMinimized")?)
        };
        require(holds()?)
    }

    fn is_node(&self, node: &S::Node, name: &'static str, wanted: &S::Node) -> Checked<bool> {
        Ok(matches!(self.system.attribute(node, name)?, Attribute::Node(found) if found == *wanted))
    }

    /// Check that a control is still in the window, below native elements only.
    fn require_in_window(&self, node: &S::Node) -> Checked<()> {
        let mut current = node.clone();
        for _ in 0..MAX_PARENTS {
            self.require_owner(&current)?;
            if current == self.window {
                return Ok(());
            }
            let role = self.role(&current)?;
            require(!self.is_web(&current, &role)?)?;
            let Attribute::Node(parent) = self.system.attribute(&current, "AXParent")? else { break };
            current = parent;
        }
        Err(UNAVAILABLE.into())
    }

    /// The number of UTF-16 units in a control.
    ///
    /// A stock secure field tells neither a count nor a range. Its value is one mask character for each unit, never
    /// the text. A value with any other character is refused, because such a field may give its text back.
    fn length(&self, node: &S::Node, masked: bool) -> Checked<usize> {
        let length = if masked {
            match self.system.attribute(node, "AXValue")? {
                Attribute::Text(text) if text.iter().all(|unit| MASKS.contains(unit)) => Some(text.len()),
                _ => None,
            }
        } else {
            match self.system.attribute(node, "AXNumberOfCharacters")? {
                Attribute::Integer(count) => usize::try_from(count).ok(),
                _ => None,
            }
        };
        Ok(length.filter(|length| *length <= MAX_TEXT).ok_or(UNAVAILABLE)?)
    }
}

impl<S: System> FieldSession for MacFields<S> {
    fn count(&self) -> usize {
        self.controls.len()
    }

    fn describe(&self, index: usize) -> Result<Facts> {
        self.base()?;
        let node = &self.controls[index];
        self.require_in_window(node)?;
        let role = self.role(node)?;
        require(role == TEXT_FIELD || role == TEXT_AREA)?;
        self.usable(node, &role)?.ok_or(UNAVAILABLE)
    }

    fn focus(&self, indices: &[usize]) -> Result<usize> {
        self.base()?;
        let focused = self.system.attribute(&self.app, "AXFocusedUIElement").map_err(Problem::from)?;
        let Attribute::Node(focused) = focused else { return Err(UNAVAILABLE) };
        let mut matches = indices.iter().filter(|index| self.controls[**index] == focused);
        match (matches.next(), matches.next()) {
            (Some(index), None) => Ok(*index),
            _ => Err(UNAVAILABLE),
        }
    }

    fn prepare(&self, index: usize, value: &str) -> Result<()> {
        let facts = self.describe(index)?;
        require(!facts.readonly && units(value) <= MAX_TEXT)?;
        self.length(&self.controls[index], facts.masked)?;
        Ok(())
    }

    fn write(&self, index: usize, value: &str, before_write: &dyn Fn() -> Result<f64>) -> Result<()> {
        let node = &self.controls[index];
        let masked = self.describe(index)?.masked;
        before_write()?;
        self.system.set_text(node, value).map_err(|_| UNAVAILABLE)?;
        require(self.length(node, masked)? == units(value))
    }

    fn read(&self, index: usize) -> Result<Zeroizing<String>> {
        let facts = self.describe(index)?;
        require(!facts.masked && facts.readonly)?;
        let node = &self.controls[index];
        let size = self.length(node, false)?;
        // The range limits the copy also when the text grows meanwhile.
        let Attribute::Text(text) = self.system.text(node, size).map_err(Problem::from)? else {
            return Err(UNAVAILABLE);
        };
        require(text.len() == size && self.length(node, false)? == size)?;
        // Three bytes hold any unit, so the text is not moved to a larger buffer.
        let mut value = Zeroizing::new(String::with_capacity(size * 3));
        for character in char::decode_utf16(text.iter().copied()) {
            value.push(character.map_err(|_| UNAVAILABLE)?);
        }
        Ok(value)
    }

    fn check(&self, indices: &[usize], facts: &[Facts], focus: usize) -> Result<()> {
        // The whole window must still be native. The walk also finds a control that was replaced: its old object can
        // still name its former parent.
        self.base()?;
        let nodes = self.walk()?;
        let present = |index: &usize| nodes.iter().any(|(node, _)| *node == self.controls[*index]);
        require(indices.iter().all(present) && indices.len() == facts.len())?;
        for (index, facts) in indices.iter().zip(facts) {
            require(self.describe(*index)? == *facts)?;
        }
        require(self.focus(indices)? == focus)
    }
}

//! Text controls of native Linux applications through AT-SPI, which needs no X11 input.
//!
//! The registry serves only to find the application. Its own accessibility connection names the process that
//! owns it, and the kept objects identify the window and the controls. A listing never returns the name or the
//! text of a control.
//!
//! The AT-SPI library is loaded when a request first needs it: a broker without a desktop has none.

use crate::native_fields::{Facts, FieldSession, FieldSessions, Result, UNAVAILABLE, require};
use crate::target::x11::{ProcessIdentity, process_identity};
use parking_lot::ReentrantMutex;
use std::ffi::{CStr, c_char, c_int, c_uint, c_void};
use std::ptr::{NonNull, null_mut};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

/// The library has one connection for the process, so only one thread uses it at a time.
static LOCK: ReentrantMutex<()> = ReentrantMutex::new(());

/// Values of `AtspiStateType`.
const ACTIVE: c_int = 1;
const DEFUNCT: c_int = 6;
const EDITABLE: c_int = 7;
const ENABLED: c_int = 8;
const FOCUSED: c_int = 12;
const MULTILINE: c_int = 17;
const SENSITIVE: c_int = 24;
const SHOWING: c_int = 25;
const VISIBLE: c_int = 30;
const USABLE: [c_int; 4] = [ENABLED, SENSITIVE, SHOWING, VISIBLE];

const PASSWORD_ROLE: &str = "password text";
const TEXT_ROLES: [&str; 3] = ["text", "entry", PASSWORD_ROLE];
const WINDOW_ROLES: [&str; 3] = ["frame", "dialog", "window"];
const WEB_ROLES: [&str; 4] = ["document web", "document frame", "embedded", "html container"];
/// Browsers have their own pins, which check the page.
const BROWSERS: [&str; 10] = [
    "chrome",
    "chromium",
    "chromium-browser",
    "firefox",
    "firefox-bin",
    "msedge",
    "helium",
    "brave",
    "brave-browser",
    "opera",
];

const CALL_TIMEOUT_MS: c_int = 400;
const SCAN_TIME: Duration = Duration::from_secs(3);
const MAX_NODES: usize = 512;
const MAX_CHILDREN: c_int = 256;
/// The deepest control below its window.
const MAX_DEPTH: usize = 32;
const MAX_TEXT: usize = 65536;

type Object = *mut c_void;
type Error = *mut *mut c_void;

/// Declares the functions of the libraries that are loaded at run time.
macro_rules! libraries {
    ($($library:ident { $($name:ident = $symbol:literal: fn($($argument:ty),*) $(-> $result:ty)?;)* })*) => {
        struct Api { $($($name: unsafe extern "C" fn($($argument),*) $(-> $result)?,)*)* }

        impl Api {
            fn load() -> Option<Self> {
                $(let $library = open(names::$library)?;)*
                Some(Api { $($(
                    // SAFETY: the symbol is this function of the library's stable interface, with this type.
                    $name: unsafe {
                        std::mem::transmute::<
                            NonNull<c_void>,
                            unsafe extern "C" fn($($argument),*) $(-> $result)?,
                        >(symbol($library, $symbol)?)
                    },
                )*)* })
            }
        }
    };
}

#[allow(non_upper_case_globals)]
mod names {
    use std::ffi::CStr;
    pub const glib: &CStr = c"libglib-2.0.so.0";
    pub const gobject: &CStr = c"libgobject-2.0.so.0";
    pub const atspi: &CStr = c"libatspi.so.0";
}

libraries! {
    glib {
        g_free = c"g_free": fn(*mut c_void);
        g_error_free = c"g_error_free": fn(*mut c_void);
    }
    gobject {
        g_object_ref = c"g_object_ref": fn(Object) -> Object;
        g_object_unref = c"g_object_unref": fn(Object);
    }
    atspi {
        init = c"atspi_init": fn() -> c_int;
        set_timeout = c"atspi_set_timeout": fn(c_int, c_int);
        get_desktop = c"atspi_get_desktop": fn(c_int) -> Object;
        clear_cache = c"atspi_accessible_clear_cache": fn(Object);
        child_count = c"atspi_accessible_get_child_count": fn(Object, Error) -> c_int;
        child_at = c"atspi_accessible_get_child_at_index": fn(Object, c_int, Error) -> Object;
        parent = c"atspi_accessible_get_parent": fn(Object, Error) -> Object;
        process_id = c"atspi_accessible_get_process_id": fn(Object, Error) -> c_uint;
        role_name = c"atspi_accessible_get_role_name": fn(Object, Error) -> *mut c_char;
        state_set = c"atspi_accessible_get_state_set": fn(Object) -> Object;
        state_contains = c"atspi_state_set_contains": fn(Object, c_int) -> c_int;
        text_interface = c"atspi_accessible_get_text_iface": fn(Object) -> Object;
        editable_interface = c"atspi_accessible_get_editable_text_iface": fn(Object) -> Object;
        character_count = c"atspi_text_get_character_count": fn(Object, Error) -> c_int;
        get_text = c"atspi_text_get_text": fn(Object, c_int, c_int, Error) -> *mut c_char;
        set_text = c"atspi_editable_text_set_text_contents": fn(Object, *const c_char, Error) -> c_int;
    }
}

fn open(name: &CStr) -> Option<NonNull<c_void>> {
    // SAFETY: a system library with a normal initializer. It is never unloaded.
    NonNull::new(unsafe { libc::dlopen(name.as_ptr(), libc::RTLD_NOW) })
}

fn symbol(library: NonNull<c_void>, name: &CStr) -> Option<NonNull<c_void>> {
    // SAFETY: the library is open and the name ends with a NUL.
    NonNull::new(unsafe { libc::dlsym(library.as_ptr(), name.as_ptr()) })
}

/// The library, once it has started. After a failed start it reports success and then ends the process at the
/// next use, so a failure is final.
fn api() -> Result<&'static Api> {
    static API: OnceLock<Option<Api>> = OnceLock::new();
    let start = || {
        let api = Api::load()?;
        // SAFETY: plain calls, under the lock.
        let started = unsafe {
            (api.set_timeout)(CALL_TIMEOUT_MS, CALL_TIMEOUT_MS);
            (api.init)()
        };
        matches!(started, 0 | 1).then_some(api)
    };
    API.get_or_init(start).as_ref().ok_or(UNAVAILABLE)
}

/// One reference to an object of the library. Its methods need [`LOCK`].
struct Node {
    api: &'static Api,
    object: NonNull<c_void>,
}

// SAFETY: every use of the object is under the lock, and the library binds no object to a thread.
unsafe impl Send for Node {}

impl Drop for Node {
    fn drop(&mut self) {
        let _lock = LOCK.lock();
        // SAFETY: this value owns one reference.
        unsafe { (self.api.g_object_unref)(self.object.as_ptr()) }
    }
}

impl Node {
    /// Take the reference that a call returned.
    fn owned(api: &'static Api, object: Object) -> Option<Self> {
        NonNull::new(object).map(|object| Node { api, object })
    }

    fn pointer(&self) -> Object {
        self.object.as_ptr()
    }

    fn another(&self) -> Result<Self> {
        // SAFETY: the object is alive.
        Node::owned(self.api, unsafe { (self.api.g_object_ref)(self.pointer()) }).ok_or(UNAVAILABLE)
    }

    /// Make a call that reports its failure through an error object. The error's text is never read.
    fn call<T>(&self, call: impl FnOnce(&Api, Object, Error) -> T) -> Result<T> {
        let mut error = null_mut();
        let value = call(self.api, self.pointer(), &raw mut error);
        if error.is_null() {
            return Ok(value);
        }
        // SAFETY: the call gave this error object to its caller.
        unsafe { (self.api.g_error_free)(error) };
        Err(UNAVAILABLE)
    }

    /// Make a call that returns a text. The library's copy is cleared, because it can hold a secret.
    fn string(&self, call: impl FnOnce(&Api, Object, Error) -> *mut c_char) -> Result<Zeroizing<String>> {
        let text = NonNull::new(self.call(call)?).ok_or(UNAVAILABLE)?;
        // SAFETY: a text with a NUL at its end that the caller owns, and that `g_free` releases.
        unsafe {
            let bytes = Zeroizing::new(CStr::from_ptr(text.as_ptr()).to_bytes().to_vec());
            std::slice::from_raw_parts_mut(text.as_ptr().cast::<u8>(), bytes.len()).zeroize();
            (self.api.g_free)(text.as_ptr().cast());
            let text = std::str::from_utf8(&bytes).map_err(|_| UNAVAILABLE)?;
            Ok(Zeroizing::new(text.to_owned()))
        }
    }

    fn clear_cache(&self) {
        // SAFETY: the object is alive.
        unsafe { (self.api.clear_cache)(self.pointer()) }
    }

    fn role(&self) -> Result<Zeroizing<String>> {
        self.clear_cache();
        // SAFETY: the object is alive.
        self.string(|api, object, error| unsafe { (api.role_name)(object, error) })
    }

    fn states(&self) -> Result<States> {
        self.clear_cache();
        // SAFETY: the object is alive; the returned set belongs to the caller.
        let set = Node::owned(self.api, unsafe { (self.api.state_set)(self.pointer()) });
        set.map(States).ok_or(UNAVAILABLE)
    }

    fn process(&self) -> Result<u32> {
        // SAFETY: the object is alive.
        self.call(|api, object, error| unsafe { (api.process_id)(object, error) })
    }

    fn children(&self) -> Result<c_int> {
        // SAFETY: the object is alive.
        let count = self.call(|api, object, error| unsafe { (api.child_count)(object, error) })?;
        require((0..=MAX_CHILDREN).contains(&count))?;
        Ok(count)
    }

    fn child(&self, index: c_int) -> Result<Option<Node>> {
        // SAFETY: the object is alive; the returned object belongs to the caller.
        let child = self.call(|api, object, error| unsafe { (api.child_at)(object, index, error) })?;
        Ok(Node::owned(self.api, child))
    }

    fn parent(&self) -> Result<Node> {
        // SAFETY: the object is alive; the returned object belongs to the caller.
        let parent = self.call(|api, object, error| unsafe { (api.parent)(object, error) })?;
        Node::owned(self.api, parent).ok_or(UNAVAILABLE)
    }

    fn text(&self) -> Result<Text> {
        // SAFETY: the object is alive; the returned interface is a reference of the caller.
        let interface = unsafe { (self.api.text_interface)(self.pointer()) };
        Node::owned(self.api, interface).map(Text).ok_or(UNAVAILABLE)
    }

    fn editable(&self) -> Result<Node> {
        // SAFETY: the object is alive; the returned interface is a reference of the caller.
        let interface = unsafe { (self.api.editable_interface)(self.pointer()) };
        Node::owned(self.api, interface).ok_or(UNAVAILABLE)
    }
}

/// The states of an object at one moment.
struct States(Node);

impl States {
    fn has(&self, state: c_int) -> bool {
        // SAFETY: the set is alive.
        unsafe { (self.0.api.state_contains)(self.0.pointer(), state) != 0 }
    }

    fn usable(&self) -> bool {
        USABLE.iter().all(|state| self.has(*state)) && !self.has(DEFUNCT)
    }
}

/// The text interface of a control.
struct Text(Node);

impl Text {
    fn count(&self) -> Result<usize> {
        // SAFETY: the interface is alive.
        let count = self.0.call(|api, object, error| unsafe { (api.character_count)(object, error) })?;
        usize::try_from(count).map_err(|_| UNAVAILABLE)
    }

    fn get(&self, end: usize) -> Result<Zeroizing<String>> {
        let end = c_int::try_from(end).map_err(|_| UNAVAILABLE)?;
        // SAFETY: the interface is alive.
        self.0.string(|api, object, error| unsafe { (api.get_text)(object, 0, end, error) })
    }
}

/// The text controls of one active window.
struct LinuxFields {
    pid: u32,
    identity: ProcessIdentity,
    window: Node,
    controls: Vec<Node>,
}

impl LinuxFields {
    fn control(&self, index: usize) -> Result<&Node> {
        self.controls.get(index).ok_or(UNAVAILABLE)
    }

    /// Check that the process and the active window are still the ones of the listing.
    fn check_window(&self) -> Result<()> {
        require(process_identity(self.pid)? == self.identity)?;
        let states = self.window.states()?;
        require(!states.has(DEFUNCT) && states.has(ACTIVE) && states.has(SHOWING))?;
        require(WINDOW_ROLES.contains(&self.window.role()?.as_str()) && self.window.process()? == self.pid)
    }

    /// Check that a control is below the window, with no web page between them.
    fn check_place(&self, control: &Node) -> Result<()> {
        let mut current = control.another()?;
        for _ in 0..MAX_DEPTH {
            if current.object == self.window.object {
                return Ok(());
            }
            require(!WEB_ROLES.contains(&current.role()?.as_str()))?;
            current = current.parent()?;
        }
        Err(UNAVAILABLE)
    }
}

/// True when `count` is the length of a text. GTK counts code points and Qt counts UTF-16 units.
fn has_length(text: &str, count: usize) -> bool {
    count == text.chars().count() || count == text.encode_utf16().count()
}

/// Read a whole text. Qt refuses an end after the text, so the end is the reported count, which has a limit; a
/// second count refuses a text that changed meanwhile.
fn read_whole(
    mut count: impl FnMut() -> Result<usize>,
    get: impl FnOnce(usize) -> Result<Zeroizing<String>>,
) -> Result<Zeroizing<String>> {
    let size = count()?;
    require((1..=MAX_TEXT).contains(&size))?;
    let text = get(size)?;
    require(count()? == size && has_length(&text, size))?;
    Ok(text)
}

impl FieldSession for LinuxFields {
    fn count(&self) -> usize {
        self.controls.len()
    }

    fn describe(&self, index: usize) -> Result<Facts> {
        let _lock = LOCK.lock();
        self.check_window()?;
        let control = self.control(index)?;
        let role = control.role()?;
        let states = control.states()?;
        require(TEXT_ROLES.contains(&role.as_str()) && states.usable() && control.process()? == self.pid)?;
        self.check_place(control)?;
        Ok(Facts {
            masked: *role == PASSWORD_ROLE,
            readonly: !states.has(EDITABLE),
            multiline: states.has(MULTILINE),
            detail: role.to_string(),
        })
    }

    fn focus(&self, indices: &[usize]) -> Result<usize> {
        let _lock = LOCK.lock();
        let mut found = None;
        for index in indices {
            if self.control(*index)?.states()?.has(FOCUSED) {
                require(found.replace(*index).is_none())?;
            }
        }
        found.ok_or(UNAVAILABLE)
    }

    fn check(&self, indices: &[usize], facts: &[Facts], focus: usize) -> Result<()> {
        // One lock for all of it: no other request can use the library between the two checks.
        let _lock = LOCK.lock();
        for (index, facts) in indices.iter().zip(facts) {
            require(self.describe(*index)? == *facts)?;
        }
        require(self.focus(indices)? == focus)
    }

    fn prepare(&self, index: usize, value: &str) -> Result<()> {
        require(value.len() <= MAX_TEXT)?;
        let _lock = LOCK.lock();
        let control = self.control(index)?;
        control.editable()?;
        control.text()?;
        Ok(())
    }

    fn write(&self, index: usize, value: &str, before_write: &dyn Fn() -> Result<f64>) -> Result<()> {
        require(!value.contains('\0'))?;
        // The size is known, so the value is copied once, into memory that is cleared.
        let mut text = Zeroizing::new(Vec::with_capacity(value.len() + 1));
        text.extend_from_slice(value.as_bytes());
        text.push(0);
        let _lock = LOCK.lock();
        let control = self.control(index)?;
        let editable = control.editable()?;
        before_write()?;
        // SAFETY: the interface is alive and the text ends with a NUL.
        let set = editable
            .call(|api, object, error| unsafe { (api.set_text)(object, text.as_ptr().cast(), error) })?;
        require(set != 0)?;
        // The length confirms the change without reading a password back.
        require(control.text()?.count()? == value.chars().count())
    }

    fn read(&self, index: usize) -> Result<Zeroizing<String>> {
        let _lock = LOCK.lock();
        let facts = self.describe(index)?;
        require(!facts.masked && facts.readonly)?;
        let text = self.control(index)?.text()?;
        read_whole(|| text.count(), |end| text.get(end))
    }
}

/// Limits the work of one listing.
struct Budget {
    deadline: Instant,
    nodes: usize,
}

/// Collect the usable text controls below a node. A web page anywhere refuses the whole window.
fn walk(node: &Node, controls: &mut Vec<Node>, budget: &mut Budget) -> Result<()> {
    budget.nodes = budget.nodes.checked_sub(1).ok_or(UNAVAILABLE)?;
    require(Instant::now() < budget.deadline)?;
    let role = node.role()?;
    require(!WEB_ROLES.contains(&role.as_str()))?;
    if TEXT_ROLES.contains(&role.as_str()) && node.states()?.usable() {
        controls.push(node.another()?);
    }
    for index in 0..node.children()? {
        walk(&node.child(index)?.ok_or(UNAVAILABLE)?, controls, budget)?;
    }
    Ok(())
}

/// The active windows of a process of this user that have text controls.
pub fn scan(pid: u32) -> Result<FieldSessions> {
    let _lock = LOCK.lock();
    let identity = process_identity(pid)?;
    let program = std::fs::read_link(format!("/proc/{pid}/exe")).map_err(|_| UNAVAILABLE)?;
    let program = program.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
    require(!BROWSERS.contains(&program.as_str()))?;
    let api = api()?;
    // SAFETY: the library has started; the returned object belongs to the caller.
    let desktop = Node::owned(api, unsafe { (api.get_desktop)(0) }).ok_or(UNAVAILABLE)?;
    let mut budget = Budget { deadline: Instant::now() + SCAN_TIME, nodes: MAX_NODES };
    let mut sessions = FieldSessions::new();
    for index in 0..desktop.children()? {
        let Some(application) = desktop.child(index)? else { continue };
        if application.process()? != pid {
            continue;
        }
        for index in 0..application.children()? {
            let Some(window) = application.child(index)? else { continue };
            if !WINDOW_ROLES.contains(&window.role()?.as_str()) || !window.states()?.has(ACTIVE) {
                continue;
            }
            let mut controls = Vec::new();
            walk(&window, &mut controls, &mut budget)?;
            if !controls.is_empty() {
                sessions.push(Box::new(LinuxFields { pid, identity: identity.clone(), window, controls }));
            }
        }
    }
    Ok(sessions)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn a_read_has_a_limit_and_refuses_a_text_that_grows() {
        let read = |sizes: [usize; 2], text: &str| {
            let calls = Cell::new(0);
            let count = || Ok(sizes[calls.replace(calls.get() + 1)]);
            read_whole(count, |end| {
                assert_eq!(end, sizes[0]);
                Ok(Zeroizing::new(text.to_owned()))
            })
            .map(|text| text.to_string())
        };
        assert_eq!(read([3, 3], "key").unwrap(), "key");
        // The same text in code points and in UTF-16 units.
        assert_eq!(read([2, 2], "a\u{1f5dd}").unwrap(), "a\u{1f5dd}");
        assert_eq!(read([3, 3], "a\u{1f5dd}").unwrap(), "a\u{1f5dd}");
        assert!(read([3, 7], "sec").is_err());
        assert!(read([3, 3], "ke").is_err());
        assert!(read([0, 0], "").is_err());
        assert!(read([MAX_TEXT + 1, MAX_TEXT + 1], "key").is_err());
    }
}

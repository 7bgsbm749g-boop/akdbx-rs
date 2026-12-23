//! The accessibility service (AXUIElement.h, AXValue.h) and the process table (libproc.h).

use super::{Answer, Attribute, Identity, Status, System, open};
use crate::native_fields::{FieldError, FieldSessions, Result, UNAVAILABLE};
use core_foundation::array::{CFArray, CFArrayRef};
use core_foundation::base::{CFIndex, CFRange, CFType, CFTypeID, CFTypeRef, TCFType};
use core_foundation::boolean::CFBoolean;
use core_foundation::number::CFNumber;
use core_foundation::string::{CFString, CFStringGetCharacters, CFStringGetLength, CFStringRef};
use core_foundation_sys::number::CFNumberIsFloatType;
use std::ffi::{OsString, c_float, c_void};
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;
use std::ptr::null;
use zeroize::Zeroizing;

/// The longest wait for one answer of an application, in seconds.
const TIMEOUT: c_float = 0.4;
/// `kAXValueCGPointType`, `kAXValueCGSizeType` and `kAXValueCFRangeType`
const POINT: u32 = 1;
const SIZE: u32 = 2;
const RANGE: u32 = 4;

/// `CGPoint` and `CGSize`: two numbers of 64 bits.
type Pair = [f64; 2];

#[link(name = "ApplicationServices", kind = "framework")]
unsafe extern "C" {
    fn AXIsProcessTrusted() -> u8;
    fn AXUIElementGetTypeID() -> CFTypeID;
    fn AXUIElementCreateSystemWide() -> CFTypeRef;
    fn AXUIElementCreateApplication(pid: libc::pid_t) -> CFTypeRef;
    fn AXUIElementSetMessagingTimeout(element: CFTypeRef, seconds: c_float) -> i32;
    fn AXUIElementGetPid(element: CFTypeRef, pid: *mut libc::pid_t) -> i32;
    fn AXUIElementCopyAttributeValue(element: CFTypeRef, name: CFStringRef, value: *mut CFTypeRef) -> i32;
    fn AXUIElementGetAttributeValueCount(element: CFTypeRef, name: CFStringRef, count: *mut CFIndex) -> i32;
    fn AXUIElementCopyAttributeValues(
        element: CFTypeRef,
        name: CFStringRef,
        index: CFIndex,
        most: CFIndex,
        values: *mut CFArrayRef,
    ) -> i32;
    fn AXUIElementIsAttributeSettable(element: CFTypeRef, name: CFStringRef, settable: *mut u8) -> i32;
    fn AXUIElementSetAttributeValue(element: CFTypeRef, name: CFStringRef, value: CFTypeRef) -> i32;
    fn AXUIElementCopyParameterizedAttributeNames(element: CFTypeRef, names: *mut CFArrayRef) -> i32;
    fn AXUIElementCopyParameterizedAttributeValue(
        element: CFTypeRef,
        name: CFStringRef,
        parameter: CFTypeRef,
        value: *mut CFTypeRef,
    ) -> i32;
    fn AXUIElementCopyElementAtPosition(
        application: CFTypeRef,
        x: c_float,
        y: c_float,
        element: *mut CFTypeRef,
    ) -> i32;
    fn AXValueGetTypeID() -> CFTypeID;
    fn AXValueCreate(kind: u32, value: *const c_void) -> CFTypeRef;
    fn AXValueGetValue(value: CFTypeRef, kind: u32, output: *mut c_void) -> u8;
}

/// True when the user let this process use the accessibility service.
pub fn accessibility_granted() -> bool {
    // SAFETY: a plain call. It shows no prompt.
    unsafe { AXIsProcessTrusted() != 0 }
}

/// List the text controls of the focused window of a process.
pub fn scan(pid: u32) -> Result<FieldSessions> {
    if !accessibility_granted() {
        return Err(FieldError::AccessibilityRequired);
    }
    open(Accessibility::new().ok_or(UNAVAILABLE)?, pid)
}

/// A user interface element.
#[derive(Clone, PartialEq)]
struct Element(CFType);

// SAFETY: an element is an immutable name of an object in another process. Its reference count is atomic, and the
// calls with it are messages to that process, which any thread may send.
unsafe impl Send for Element {}

fn done(status: i32) -> Answer<()> {
    if status == 0 { Ok(()) } else { Err(Status::from_code(status)) }
}

/// Take the object that a call returned with a success. The caller owns it.
fn owned(status: i32, value: CFTypeRef) -> Answer<CFType> {
    done(status)?;
    if value.is_null() {
        return Err(Status::Other);
    }
    // SAFETY: the object is live, and the copy rule gives its reference to this caller.
    Ok(unsafe { CFType::wrap_under_create_rule(value) })
}

fn element(value: CFType) -> Answer<Element> {
    // SAFETY: a plain call.
    if value.type_of() == unsafe { AXUIElementGetTypeID() } { Ok(Element(value)) } else { Err(Status::Other) }
}

fn text(value: &CFString) -> Zeroizing<Vec<u16>> {
    let value = value.as_concrete_TypeRef();
    // SAFETY: the string is live, and the buffer has room for all its units.
    unsafe {
        let length = CFStringGetLength(value);
        let mut units = Zeroizing::new(vec![0_u16; usize::try_from(length).unwrap_or(0)]);
        CFStringGetCharacters(value, CFRange { location: 0, length }, units.as_mut_ptr());
        units
    }
}

fn pair(value: &CFType, kind: u32) -> Option<Pair> {
    let mut pair = Pair::default();
    // SAFETY: the object is an `AXValue`, and the output has the size of a point and of a size. The call writes
    // nothing when the object holds another kind.
    let is = unsafe { AXValueGetValue(value.as_CFTypeRef(), kind, pair.as_mut_ptr().cast()) != 0 };
    is.then_some(pair)
}

fn attribute(value: CFType) -> Attribute<Element> {
    if let Some(string) = value.downcast::<CFString>() {
        return Attribute::Text(text(&string));
    }
    if let Some(value) = value.downcast::<CFBoolean>() {
        return Attribute::Bool(value.into());
    }
    if let Some(number) = value.downcast::<CFNumber>() {
        // SAFETY: the number is live.
        let is_float = unsafe { CFNumberIsFloatType(number.as_concrete_TypeRef()) != 0 };
        return number.to_i64().filter(|_| !is_float).map_or(Attribute::Other, Attribute::Integer);
    }
    // SAFETY: a plain call.
    if value.type_of() == unsafe { AXValueGetTypeID() } {
        if let Some([x, y]) = pair(&value, POINT) {
            return Attribute::Point(x, y);
        }
        return pair(&value, SIZE).map_or(Attribute::Other, |[width, height]| Attribute::Size(width, height));
    }
    element(value).map_or(Attribute::Other, Attribute::Node)
}

fn array(status: i32, values: CFArrayRef) -> Answer<CFArray<CFType>> {
    done(status)?;
    if values.is_null() {
        return Err(Status::Other);
    }
    // SAFETY: the array is live and holds objects, and the copy rule gives its reference to this caller.
    Ok(unsafe { CFArray::wrap_under_create_rule(values) })
}

struct Accessibility {
    desktop: Element,
}

impl Accessibility {
    fn new() -> Option<Self> {
        // SAFETY: the call returns a new element, which `owned` takes.
        let desktop = Element(owned(0, unsafe { AXUIElementCreateSystemWide() }).ok()?);
        // On the element of the whole desktop, the time limit is the one of every element of this process.
        // SAFETY: the element is live.
        let status = unsafe { AXUIElementSetMessagingTimeout(desktop.0.as_CFTypeRef(), TIMEOUT) };
        (status == 0).then_some(Accessibility { desktop })
    }
}

fn name(name: &'static str) -> CFString {
    CFString::from_static_string(name)
}

// SAFETY of the calls below: every object is live during its call, and each output has room for its value.
impl System for Accessibility {
    type Node = Element;

    fn trusted(&self) -> bool {
        accessibility_granted()
    }

    fn identity(&self, pid: i32) -> Option<Identity> {
        // SAFETY: the structure has only numbers and characters, so zero bytes are a valid value.
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = size_of_val(&info) as i32;
        let output = (&raw mut info).cast();
        // SAFETY: `size` is the size of the structure behind the pointer.
        let written = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, output, size) };
        let own = rustix::process::getuid().as_raw();
        if written != size
            || i32::try_from(info.pbi_pid) != Ok(pid)
            || [info.pbi_uid, info.pbi_ruid, info.pbi_svuid] != [own; 3]
        {
            return None;
        }
        let mut path = vec![0_u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        // SAFETY: the length is the buffer's own.
        let length = unsafe { libc::proc_pidpath(pid, path.as_mut_ptr().cast(), path.len() as u32) };
        path.truncate(usize::try_from(length).ok().filter(|length| *length > 0)?);
        Some(Identity {
            executable: PathBuf::from(OsString::from_vec(path)),
            started: (info.pbi_start_tvsec, info.pbi_start_tvusec),
        })
    }

    fn application(&self, pid: i32) -> Answer<Element> {
        // SAFETY: the call returns a new element, which `owned` takes.
        owned(0, unsafe { AXUIElementCreateApplication(pid) }).map(Element)
    }

    fn attribute(&self, node: &Element, key: &'static str) -> Answer<Attribute<Element>> {
        let (key, mut value) = (name(key), null());
        // SAFETY: see above.
        let status = unsafe {
            AXUIElementCopyAttributeValue(node.0.as_CFTypeRef(), key.as_concrete_TypeRef(), &mut value)
        };
        owned(status, value).map(attribute)
    }

    fn is_settable(&self, node: &Element, key: &'static str) -> Answer<bool> {
        let (key, mut settable) = (name(key), 0);
        // SAFETY: see above.
        done(unsafe {
            AXUIElementIsAttributeSettable(node.0.as_CFTypeRef(), key.as_concrete_TypeRef(), &mut settable)
        })?;
        Ok(settable != 0)
    }

    fn has_parameterized(&self, node: &Element, key: &'static str) -> Answer<bool> {
        let mut names = null();
        // SAFETY: see above.
        let status = unsafe { AXUIElementCopyParameterizedAttributeNames(node.0.as_CFTypeRef(), &mut names) };
        let wanted = name(key).into_CFType();
        Ok(array(status, names)?.iter().any(|name| *name == wanted))
    }

    fn child_count(&self, node: &Element) -> Answer<i64> {
        let (key, mut count) = (name("AXChildren"), 0);
        // SAFETY: see above.
        done(unsafe {
            AXUIElementGetAttributeValueCount(node.0.as_CFTypeRef(), key.as_concrete_TypeRef(), &mut count)
        })?;
        Ok(count as i64)
    }

    fn children(&self, node: &Element, count: usize) -> Answer<Vec<Element>> {
        let (key, mut values) = (name("AXChildren"), null());
        let count = CFIndex::try_from(count).map_err(|_| Status::Other)?;
        // SAFETY: see above.
        let status = unsafe {
            let node = node.0.as_CFTypeRef();
            AXUIElementCopyAttributeValues(node, key.as_concrete_TypeRef(), 0, count, &mut values)
        };
        array(status, values)?.iter().map(|child| element(child.clone())).collect()
    }

    fn pid(&self, node: &Element) -> Answer<i32> {
        let mut pid = 0;
        // SAFETY: see above.
        done(unsafe { AXUIElementGetPid(node.0.as_CFTypeRef(), &mut pid) })?;
        Ok(pid)
    }

    fn element_at(&self, x: f64, y: f64) -> Answer<Element> {
        let mut found = null();
        // SAFETY: see above.
        let status = unsafe {
            let desktop = self.desktop.0.as_CFTypeRef();
            AXUIElementCopyElementAtPosition(desktop, x as c_float, y as c_float, &mut found)
        };
        element(owned(status, found)?)
    }

    fn set_text(&self, node: &Element, value: &str) -> Answer<()> {
        let (key, value) = (name("AXValue"), CFString::new(value));
        // SAFETY: see above.
        done(unsafe {
            AXUIElementSetAttributeValue(
                node.0.as_CFTypeRef(),
                key.as_concrete_TypeRef(),
                value.as_CFTypeRef(),
            )
        })
    }

    fn text(&self, node: &Element, length: usize) -> Answer<Attribute<Element>> {
        let length = CFIndex::try_from(length).map_err(|_| Status::Other)?;
        let range = CFRange { location: 0, length };
        // SAFETY: the pointer leads to a range, which the call copies.
        let range = owned(0, unsafe { AXValueCreate(RANGE, (&raw const range).cast()) })?;
        let (key, mut value) = (name("AXStringForRange"), null());
        // SAFETY: see above.
        let status = unsafe {
            AXUIElementCopyParameterizedAttributeValue(
                node.0.as_CFTypeRef(),
                key.as_concrete_TypeRef(),
                range.as_CFTypeRef(),
                &mut value,
            )
        };
        owned(status, value).map(attribute)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_of_the_service_keep_their_kind() {
        let node = |value: CFType| attribute(value);
        let units = |text: &str| text.encode_utf16().collect::<Vec<_>>();
        let text = node(CFString::new("a🐈").into_CFType());
        assert!(matches!(text, Attribute::Text(text) if *text == units("a🐈")));
        assert!(matches!(node(CFBoolean::true_value().into_CFType()), Attribute::Bool(true)));
        assert!(matches!(node(CFNumber::from(7_i64).into_CFType()), Attribute::Integer(7)));
        assert!(matches!(node(CFNumber::from(7.0_f64).into_CFType()), Attribute::Other));
        let value = |kind, pair: Pair| {
            // SAFETY: the pointer leads to two numbers, as the kind asks for.
            node(owned(0, unsafe { AXValueCreate(kind, pair.as_ptr().cast()) }).unwrap())
        };
        assert!(matches!(value(POINT, [1.5, -2.0]), Attribute::Point(1.5, -2.0)));
        assert!(matches!(value(SIZE, [3.0, 4.0]), Attribute::Size(3.0, 4.0)));
        let system = Accessibility::new().unwrap();
        let app = system.application(std::process::id() as i32).unwrap();
        assert!(matches!(node(app.0.clone()), Attribute::Node(node) if node == app));
        assert_eq!(system.pid(&app), Ok(std::process::id() as i32));
        assert!(app != system.desktop);
    }

    #[test]
    fn the_process_table_names_only_processes_of_this_user() {
        let system = Accessibility::new().unwrap();
        let own = system.identity(std::process::id() as i32).unwrap();
        assert_eq!(own.executable.file_name(), std::env::current_exe().unwrap().file_name());
        assert!(own.started.0 > 1_600_000_000);
        // Process 1 belongs to root.
        assert!(rustix::process::getuid().is_root() || system.identity(1).is_none());
        assert!(system.identity(0).is_none() && system.identity(-1).is_none());
    }

    #[test]
    fn a_scan_needs_the_permission() {
        if !accessibility_granted() {
            assert_eq!(scan(std::process::id()).err(), Some(FieldError::AccessibilityRequired));
        }
    }
}

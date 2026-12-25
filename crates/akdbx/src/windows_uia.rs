//! The text fields of WPF windows, through UI Automation.
//!
//! An error of UI Automation can carry text of the application, so no error leaves this module with a reason.

use crate::native_fields::{Facts, FieldSession, MAX_TEXT, Result, UNAVAILABLE, require};
use crate::windows_fields::{Bound, only, text_of};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use windows::Win32::Foundation::HWND;
use windows::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance, CoIncrementMTAUsage, SAFEARRAY};
use windows::Win32::System::Ole::{
    SafeArrayDestroy, SafeArrayGetDim, SafeArrayGetElement, SafeArrayGetLBound, SafeArrayGetUBound,
    SafeArrayGetVartype,
};
use windows::Win32::System::Variant::{VT_BOOL, VT_I4};
use windows::Win32::UI::Accessibility::{
    CUIAutomation8, IUIAutomation2, IUIAutomationElement, IUIAutomationTextPattern, IUIAutomationTreeWalker,
    IUIAutomationValuePattern, TextPatternRangeEndpoint_End, TextPatternRangeEndpoint_Start,
    TextUnit_Character, UIA_DocumentControlTypeId, UIA_EditControlTypeId, UIA_IsPasswordPropertyId,
    UIA_TextPatternId, UIA_ValuePatternId,
};
use windows::core::BSTR;
use zeroize::Zeroizing;

/// WPF builds its provider when the first request arrives, so a starting or busy application can answer that request
/// slowly. Only the first connection waits up to the default of Windows; later requests keep the short limit, so an
/// application that hangs fails fast.
const FIRST_CONNECTION: u32 = 2000;
const REQUEST: u32 = 500;
/// The first connection and the walk share one limit, inside the time that the client gives to a list.
const COLLECT: Duration = Duration::from_secs(4);
const MAX_ELEMENTS: usize = 512;
const MAX_DEPTH: usize = 48;
const MAX_CONTROLS: usize = 128;

/// The result of a call without its error text.
trait Plain<T> {
    fn plain(self) -> Result<T>;
    /// A call that found nothing gives no error number.
    fn found(self) -> Result<Option<T>>;
}

impl<T> Plain<T> for windows::core::Result<T> {
    fn plain(self) -> Result<T> {
        self.map_err(|_| UNAVAILABLE)
    }

    fn found(self) -> Result<Option<T>> {
        match self {
            Ok(value) => Ok(Some(value)),
            Err(error) if error.code().is_ok() => Ok(None),
            Err(_) => Err(UNAVAILABLE),
        }
    }
}

/// Keep the multithreaded apartment of this process open. Every thread that never chose another one belongs to it, and
/// no thread of the broker does.
fn enter_apartment() -> Result<()> {
    static OPEN: OnceLock<bool> = OnceLock::new();
    // SAFETY: the call has no pointers, and the apartment stays open to the end of the process.
    require(*OPEN.get_or_init(|| unsafe { CoIncrementMTAUsage() }.is_ok()))
}

/// A text of the system that can be secret, erased after its use.
struct Erased(BSTR);

impl Drop for Erased {
    fn drop(&mut self) {
        let (start, size) = (self.0.as_ptr().cast_mut(), self.0.len());
        for index in 0..size {
            // SAFETY: the text belongs to this value alone and has `size` units.
            unsafe { start.add(index).write_volatile(0) };
        }
    }
}

struct Array(*mut SAFEARRAY);

impl Drop for Array {
    fn drop(&mut self) {
        // SAFETY: the array was given away to this value and is freed once.
        let _ = unsafe { SafeArrayDestroy(self.0) };
    }
}

/// The number of an element that stays the same while the element lives.
fn runtime_id(element: &IUIAutomationElement) -> Result<Vec<i32>> {
    // SAFETY: the element is valid, and a successful call gives the array away. The type and the bounds of the array
    // are checked before a number is read into a place of its size.
    unsafe {
        let array = Array(element.GetRuntimeId().plain()?);
        if array.0.is_null() {
            return Ok(Vec::new());
        }
        require(SafeArrayGetDim(array.0) == 1 && SafeArrayGetVartype(array.0).plain()? == VT_I4)?;
        let (first, last) =
            (SafeArrayGetLBound(array.0, 1).plain()?, SafeArrayGetUBound(array.0, 1).plain()?);
        let number = |index: i32| {
            let mut number = 0_i32;
            SafeArrayGetElement(array.0, &index, (&raw mut number).cast()).plain()?;
            Ok(number)
        };
        (first..=last).map(number).collect()
    }
}

/// Whether the element is a part of the WPF window itself: not of a hosted web document or another framework.
fn is_wpf(element: &IUIAutomationElement, pid: u32) -> Result<bool> {
    // SAFETY: the element is valid.
    unsafe {
        Ok(u32::try_from(element.CurrentProcessId().plain()?) == Ok(pid)
            && element.CurrentFrameworkId().plain()? == "WPF"
            && element.CurrentControlType().plain()? != UIA_DocumentControlTypeId)
    }
}

fn is_usable(element: &IUIAutomationElement) -> Result<bool> {
    // SAFETY: the element is valid.
    unsafe {
        Ok(element.CurrentIsEnabled().plain()?.as_bool()
            && !element.CurrentIsOffscreen().plain()?.as_bool()
            && element.CurrentIsKeyboardFocusable().plain()?.as_bool())
    }
}

fn value_pattern(element: &IUIAutomationElement) -> Result<IUIAutomationValuePattern> {
    // SAFETY: the element is valid, and the interface belongs to the pattern.
    unsafe { element.GetCurrentPatternAs(UIA_ValuePatternId) }.plain()
}

fn text_pattern(element: &IUIAutomationElement) -> Result<IUIAutomationTextPattern> {
    // SAFETY: the element is valid, and the interface belongs to the pattern.
    unsafe { element.GetCurrentPatternAs(UIA_TextPatternId) }.plain()
}

struct Control {
    element: IUIAutomationElement,
    id: Vec<i32>,
}

/// The fields of one WPF window. The elements are kept, so a check asks the same control again.
pub struct WpfFields {
    bound: Bound,
    automation: IUIAutomation2,
    walker: IUIAutomationTreeWalker,
    root: IUIAutomationElement,
    controls: Vec<Control>,
}

// SAFETY: the objects were made in the multithreaded apartment, which stays open, and every thread of this process that
// uses them belongs to it. Such objects can be called from each of its threads.
unsafe impl Send for WpfFields {}

struct Walk<'a> {
    pid: u32,
    walker: &'a IUIAutomationTreeWalker,
    deadline: Instant,
    remaining: usize,
    controls: Vec<Control>,
}

impl Walk<'_> {
    fn visit(&mut self, node: &IUIAutomationElement, depth: usize) -> Result<()> {
        require(self.remaining > 0 && depth <= MAX_DEPTH && Instant::now() < self.deadline)?;
        self.remaining -= 1;
        if !is_wpf(node, self.pid)? {
            return Ok(());
        }
        // SAFETY: the elements are valid.
        unsafe {
            if node.CurrentControlType().plain()? == UIA_EditControlTypeId {
                let class = node.CurrentClassName().plain()?;
                if (class == "TextBox" || class == "PasswordBox") && is_usable(node)? {
                    let id = runtime_id(node)?;
                    let known = self.controls.iter().any(|control| control.id == id);
                    require(!id.is_empty() && !known && self.controls.len() < MAX_CONTROLS)?;
                    self.controls.push(Control { element: node.clone(), id });
                }
                return Ok(());
            }
            let mut child = self.walker.GetFirstChildElement(node).found()?;
            while let Some(node) = child {
                self.visit(&node, depth + 1)?;
                child = self.walker.GetNextSiblingElement(&node).found()?;
            }
        }
        Ok(())
    }
}

impl WpfFields {
    pub(crate) fn new(bound: Bound) -> Result<WpfFields> {
        enter_apartment()?;
        // SAFETY: this thread belongs to the apartment, and the interface belongs to the class.
        let (automation, walker, root, deadline) = unsafe {
            let automation: IUIAutomation2 =
                CoCreateInstance(&CUIAutomation8, None, CLSCTX_INPROC_SERVER).plain()?;
            automation.SetAutoSetFocus(false).plain()?;
            automation.SetTransactionTimeout(REQUEST).plain()?;
            automation.SetConnectionTimeout(FIRST_CONNECTION).plain()?;
            let deadline = Instant::now() + COLLECT;
            let root = automation.ElementFromHandle(HWND(bound.window as _)).plain()?;
            automation.SetConnectionTimeout(REQUEST).plain()?;
            let walker = automation.RawViewWalker().plain()?;
            (automation, walker, root, deadline)
        };
        let mut walk =
            Walk { pid: bound.pid, walker: &walker, deadline, remaining: MAX_ELEMENTS, controls: Vec::new() };
        walk.visit(&root, 0)?;
        let controls = walk.controls;
        require(!controls.is_empty())?;
        Ok(WpfFields { bound, automation, walker, root, controls })
    }

    fn is_same(&self, one: &IUIAutomationElement, other: &IUIAutomationElement) -> Result<bool> {
        // SAFETY: the elements are valid.
        Ok(unsafe { self.automation.CompareElements(one, other) }.plain()?.as_bool())
    }

    /// Refuse an element that is not in this window any more.
    fn check_place(&self, element: &IUIAutomationElement) -> Result<()> {
        let mut node = element.clone();
        for _ in 0..=MAX_DEPTH {
            require(is_wpf(&node, self.bound.pid)?)?;
            if self.is_same(&node, &self.root)? {
                // SAFETY: a number that is no window makes the call fail.
                let root =
                    unsafe { self.automation.ElementFromHandle(HWND(self.bound.window as _)) }.plain()?;
                return require(self.is_same(&self.root, &root)?);
            }
            // SAFETY: the element is valid.
            node = unsafe { self.walker.GetParentElement(&node) }.plain()?;
        }
        Err(UNAVAILABLE)
    }

    /// Whether the control masks its text, by both its class and its property.
    fn is_masked(element: &IUIAutomationElement) -> Result<bool> {
        // SAFETY: the element is valid. The default value is ignored: a property that is not there allows no read.
        let (masked, class) = unsafe {
            let masked = element.GetCurrentPropertyValueEx(UIA_IsPasswordPropertyId, true).plain()?;
            (masked, element.CurrentClassName().plain()?)
        };
        require(masked.vt() == VT_BOOL)?;
        let masked = bool::try_from(&masked).map_err(|_| UNAVAILABLE)?;
        require(class == if masked { "PasswordBox" } else { "TextBox" })?;
        Ok(masked)
    }
}

impl FieldSession for WpfFields {
    fn count(&self) -> usize {
        self.controls.len()
    }

    fn describe(&self, index: usize) -> Result<Facts> {
        let now = self.bound.check()?;
        let Control { element, id } = &self.controls[index];
        require(now.focus == self.bound.window && runtime_id(element)? == *id)?;
        // SAFETY: the element is valid.
        let kind = unsafe { element.CurrentControlType() }.plain()?;
        require(kind == UIA_EditControlTypeId && is_usable(element)?)?;
        self.check_place(element)?;
        let masked = Self::is_masked(element)?;
        // SAFETY: the pattern is valid.
        let readonly = unsafe { value_pattern(element)?.CurrentIsReadOnly() }.plain()?.as_bool();
        text_pattern(element)?;
        // UI Automation does not tell whether a field takes several lines.
        Ok(Facts { masked, readonly, multiline: false, detail: format!("{id:?}") })
    }

    fn focus(&self, indices: &[usize]) -> Result<usize> {
        self.bound.check()?;
        // SAFETY: the objects are valid.
        let focused = unsafe {
            let focused = self.automation.GetFocusedElement().plain()?;
            let own = u32::try_from(focused.CurrentProcessId().plain()?) == Ok(self.bound.pid);
            require(own && focused.CurrentHasKeyboardFocus().plain()?.as_bool())?;
            focused
        };
        let id = runtime_id(&focused)?;
        let mut found = Vec::new();
        for index in indices {
            let control = &self.controls[*index];
            if self.is_same(&control.element, &focused)? && control.id == id {
                found.push(*index);
            }
        }
        only(found.into_iter())
    }

    fn prepare(&self, index: usize, _value: &str) -> Result<()> {
        require(!self.describe(index)?.readonly)?;
        // SAFETY: the pattern is valid.
        unsafe { text_pattern(&self.controls[index].element)?.DocumentRange() }.plain()?;
        Ok(())
    }

    fn write(&self, index: usize, value: &str, before_write: &dyn Fn() -> Result<f64>) -> Result<()> {
        let element = &self.controls[index].element;
        let pattern = value_pattern(element)?;
        let masked = self.describe(index)?.masked;
        let size = value.encode_utf16().count();
        let text = {
            // With its full size from the start, the list never leaves a copy in memory that it freed.
            let mut units = Zeroizing::new(Vec::with_capacity(size));
            units.extend(value.encode_utf16());
            Erased(BSTR::from_wide(&units))
        };
        before_write()?;
        // SAFETY: the objects and the text are valid.
        unsafe {
            pattern.SetValue(&text.0).plain()?;
            if !masked {
                // A search of UI Automation compares by language rules: it finds equivalent text and skips characters
                // without a width. So the units of the text are compared here.
                return require(Erased(pattern.CurrentValue().plain()?).0 == text.0);
            }
            // The field for a password shows one mask character for each unit.
            let span = text_pattern(element)?.DocumentRange().plain()?;
            let whole = span.Clone().plain()?;
            let (start, end) = (TextPatternRangeEndpoint_Start, TextPatternRangeEndpoint_End);
            span.MoveEndpointByRange(end, &span, start).plain()?;
            let size = i32::try_from(size).map_err(|_| UNAVAILABLE)?;
            require(span.MoveEndpointByUnit(end, TextUnit_Character, size + 1).plain()? == size)?;
            require(span.CompareEndpoints(end, &whole, end).plain()? == 0)
        }
    }

    fn read(&self, index: usize) -> Result<Zeroizing<String>> {
        let facts = self.describe(index)?;
        require(!facts.masked && facts.readonly)?;
        // SAFETY: the pattern is valid.
        let text = unsafe {
            let range = text_pattern(&self.controls[index].element)?.DocumentRange().plain()?;
            Erased(range.GetText(MAX_TEXT as i32 + 1).plain()?)
        };
        require((1..=MAX_TEXT).contains(&text.0.len()))?;
        text_of(&text.0)
    }
}

//! Pins of a real window with text controls. The window belongs to the thread of the test, and every value is made up.
#![cfg(windows)]

use akdbx::clock::{Clock, monotonic};
use akdbx::json::{Object, Value, json};
use akdbx::native_fields::{FillFields, NativeFields, NativePin};
use akdbx::site_url::{Origin, https_origin};
use akdbx::target::windows::WindowsTyper;
use akdbx::target::{Step, Typer};
use akdbx::target_error::DeliveryError;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::UI::Input::KeyboardAndMouse::SetFocus;
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, ES_PASSWORD, ES_READONLY, GWL_STYLE, GetWindowLongW,
    GetWindowTextW, RegisterClassW, SetForegroundWindow, SetWindowLongW, SetWindowTextW, WINDOW_EX_STYLE,
    WINDOW_STYLE, WNDCLASSW, WS_CHILD, WS_OVERLAPPEDWINDOW, WS_VISIBLE,
};
use windows::core::{HSTRING, w};

const SITE: &str = "https://example.test/";
const FIELDS: FillFields = FillFields { card: &["cc-number"], identity: &["address-line1"] };
const YES: &dyn Fn() -> bool = &|| true;
const SHOWN: &str = "invented-capture-key";

unsafe extern "system" fn message(window: HWND, message: u32, word: WPARAM, long: LPARAM) -> LRESULT {
    // SAFETY: these are the values that the system gave to this function.
    unsafe { DefWindowProcW(window, message, word, long) }
}

/// A window with a user name, a password, a shown key and one more field.
struct Lab {
    fields: NativeFields,
    window: HWND,
    entries: Vec<HWND>,
}

impl Lab {
    fn new() -> Lab {
        let class = w!("AkdbxSyntheticNativeFields");
        let description =
            WNDCLASSW { lpszClassName: class, lpfnWndProc: Some(message), ..Default::default() };
        let make = |class, text: &str, style: WINDOW_STYLE, top: i32, parent: Option<HWND>| {
            let text = HSTRING::from(text);
            // SAFETY: the names have their end marks and live during the call.
            unsafe {
                CreateWindowExW(
                    WINDOW_EX_STYLE(0),
                    class,
                    &text,
                    style | WS_VISIBLE,
                    10,
                    top,
                    420,
                    if parent.is_none() { 260 } else { 35 },
                    parent,
                    None,
                    None,
                    None,
                )
            }
            .unwrap()
        };
        // SAFETY: the class name is a constant, and the function has the form that the system calls.
        assert_ne!(unsafe { RegisterClassW(&description) }, 0);
        let window = make(class, "Synthetic native field lab", WS_OVERLAPPEDWINDOW, 40, None);
        let styles = [0, ES_PASSWORD, ES_READONLY, 0];
        let entries = styles.iter().zip(0..).map(|(style, row)| {
            let text = if row == 2 { SHOWN } else { "" };
            make(w!("Edit"), text, WS_CHILD | WINDOW_STYLE(*style as u32), 10 + 45 * row, Some(window))
        });
        let entries = entries.collect();
        // SAFETY: the call has no pointer.
        let _ = unsafe { SetForegroundWindow(window) };
        Lab { fields: NativeFields::new(Clock::monotonic(), FIELDS), window, entries }
    }

    fn focus(&self, entry: usize) {
        // SAFETY: the window belongs to this thread.
        unsafe { SetFocus(Some(self.entries[entry])) }.unwrap();
    }

    fn text(&self, entry: usize) -> String {
        let mut text = [0; 100];
        // SAFETY: the call gets the size of the buffer with it.
        let size = unsafe { GetWindowTextW(self.entries[entry], &mut text) };
        String::from_utf16(&text[..size as usize]).unwrap()
    }

    fn clear(&self) {
        for entry in [0, 1] {
            // SAFETY: the text is a constant.
            unsafe { SetWindowTextW(self.entries[entry], w!("")) }.unwrap();
        }
    }

    /// Focus an entry and list the window.
    fn list(&self, focus: usize) -> Value {
        self.focus(focus);
        let request =
            json!({"action": "list-native-fields", "native_protocol": 1, "pid": std::process::id()});
        let answer = self.fields.discover(&object(&request)).unwrap();
        assert!(!answer.to_string().contains("invented"));
        answer["windows"][0].clone()
    }

    fn pin(&self, window: &Value, mode: &str, control: usize, more: Value) -> NativePin {
        let mut request = object(&json!({
            "action": "pin-native-target", "native_protocol": 1, "window": window["window"], "control": control,
            "mode": mode, "service_url": SITE}));
        request.extend(object(&more));
        let receipt = self.fields.pin(&request).unwrap();
        self.fields.take(receipt["target"].as_str().unwrap(), None).unwrap().unwrap()
    }

    fn deliver(&self, pin: &NativePin, mode: &str, user: &str, password: &str) -> Result<(), DeliveryError> {
        self.fields.deliver_password(pin, mode, user, password, &origins(), YES, monotonic() + 4.0)
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        // SAFETY: the window belongs to this thread.
        let _ = unsafe { DestroyWindow(self.window) };
    }
}

fn object(value: &Value) -> Object {
    value.as_object().cloned().unwrap()
}

fn origins() -> [Origin; 1] {
    [https_origin(SITE).unwrap()]
}

/// One test, because only one window has the foreground.
#[test]
fn a_window_takes_values_only_in_its_pinned_controls() {
    let lab = Lab::new();
    let refused = Err(DeliveryError { started: false });

    let window = lab.list(0);
    let row = |control: usize| json!({"control": control, "password": control == 1, "readonly": control == 2, "focused": control == 0});
    assert_eq!(window["controls"], json!([row(0), row(1), row(2), row(3)]));
    lab.focus(1);
    let pin = lab.pin(&window, "login", 1, json!({"username_control": 0}));
    let (user, password) = ("invented-user", "invented-pássword-✓");
    lab.deliver(&pin, "login", user, password).unwrap();
    assert_eq!((lab.text(0).as_str(), lab.text(1).as_str()), (user, password));

    let pin = lab.pin(&lab.list(2), "read", 2, json!({}));
    let value = lab.fields.read(&pin, &origins(), YES, monotonic() + 4.0).unwrap();
    assert_eq!(value.as_str(), SHOWN);

    // Another focus ends a pin.
    lab.clear();
    let pin = lab.pin(&lab.list(1), "password", 1, json!({}));
    lab.focus(0);
    assert_eq!(lab.deliver(&pin, "password", "", "must-not-arrive"), refused);

    // A control that changes the letters gets nothing.
    for (entry, style) in [(0, 0x8), (1, 0x10), (0, 0x400)] {
        // SAFETY: the window belongs to this thread, and the calls have no pointers.
        let old = unsafe { GetWindowLongW(lab.entries[entry], GWL_STYLE) };
        // SAFETY: as above.
        unsafe { SetWindowLongW(lab.entries[entry], GWL_STYLE, old | style) };
        let window = lab.list(0);
        lab.focus(1);
        let pin = lab.pin(&window, "login", 1, json!({"username_control": 0}));
        assert_eq!(lab.deliver(&pin, "login", "MixedUser", "MixedPassword"), refused);
        // SAFETY: as above.
        unsafe { SetWindowLongW(lab.entries[entry], GWL_STYLE, old) };
    }
    assert_eq!((lab.text(0), lab.text(1)), (String::new(), String::new()));

    // A pin of the window types into the control with the focus.
    lab.focus(3);
    let typer = WindowsTyper::default();
    let pin = typer.capture(std::process::id(), lab.window.0 as u64, None).unwrap();
    assert_eq!(typer.deliver(&pin, &[Step::Text("a"), Step::Tab], YES, None), refused);
    typer.deliver(&pin, &[Step::Text("0482-é-😀")], YES, None).unwrap();
    assert_eq!(lab.text(3), "0482-é-😀");
    lab.focus(0);
    assert_eq!(typer.deliver(&pin, &[Step::Text("no")], YES, None), refused);
    assert_eq!(lab.text(0), "");
}

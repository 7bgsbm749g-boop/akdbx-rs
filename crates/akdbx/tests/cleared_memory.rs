//! No block of memory still has a secret of a message when it is given back.

use akdbx::json::{self, SecretObject, json};
use akdbx::protocol::{MAX_MESSAGE, frame};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use zeroize::Zeroizing;

const SECRET: &str = "a-secret-of-a-message";

/// Counts the secrets in each block at the moment when it is given back.
struct Watch;

#[global_allocator]
static MEMORY: Watch = Watch;
static WATCHING: AtomicBool = AtomicBool::new(false);
static FOUND: AtomicUsize = AtomicUsize::new(0);

// SAFETY: the system allocator does the work.
unsafe impl GlobalAlloc for Watch {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the same conditions. With zeros, `dealloc` can read a block that was never written.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        if WATCHING.load(Ordering::Relaxed) {
            // SAFETY: the whole block has a value.
            let bytes = unsafe { std::slice::from_raw_parts(block, layout.size()) };
            let count = bytes.windows(SECRET.len()).filter(|part| *part == SECRET.as_bytes()).count();
            FOUND.fetch_add(count, Ordering::Relaxed);
        }
        // SAFETY: the same conditions.
        unsafe { System.dealloc(block, layout) }
    }
}

#[test]
fn a_secret_of_a_message_does_not_stay_in_memory() {
    for end in ["", "\n", "\u{1}é\""] {
        for size in [100, 5_000, 20_000, 40_000, MAX_MESSAGE] {
            let line = format!("{SECRET}{end}");
            let secret = line.repeat(size / line.len());
            let value =
                json!({"before": [[1, 2], {}, null], "secret": secret, "after": [[[[{"a": ["b"]}]]]]});
            WATCHING.store(true, Ordering::Relaxed);
            let framed = frame(&value).map(Zeroizing::new).is_ok();
            let object = SecretObject::new().value("a", &json!(["b"])).text("secret", &secret);
            let outer = SecretObject::new().text("more", &secret).object("inner", object).finish();
            let texts = [json::spaced(&value), json::indented(&value, 2), json::canonical(&value)];
            drop((outer, texts.map(Zeroizing::new)));
            WATCHING.store(false, Ordering::Relaxed);
            assert_eq!(FOUND.load(Ordering::Relaxed), 0, "{end:?} {size}");
            assert!(framed || size > 20_000);
        }
    }
}

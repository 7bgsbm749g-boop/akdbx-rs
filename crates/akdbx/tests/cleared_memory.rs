//! No block of memory still has a secret when it is given back.

use akdbx::json::{self, SecretObject, json};
use akdbx::protocol::{MAX_MESSAGE, frame};
use parking_lot::{Mutex, RwLock};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
use zeroize::Zeroizing;

const SECRET: &str = "a-secret-of-a-message";

/// Counts the secrets in each block at the moment when it is given back.
struct Watch;

#[global_allocator]
static MEMORY: Watch = Watch;
static SECRETS: RwLock<&[&[u8]]> = RwLock::new(&[]);
static FOUND: AtomicUsize = AtomicUsize::new(0);

/// How many secrets stay in the memory that this work gives back.
fn found(secrets: &'static [&'static [u8]], work: impl FnOnce()) -> usize {
    static ONE: Mutex<()> = Mutex::new(());
    let _one = ONE.lock();
    *SECRETS.write() = secrets;
    work();
    *SECRETS.write() = &[];
    FOUND.swap(0, Ordering::Relaxed)
}

// SAFETY: the system allocator does the work.
unsafe impl GlobalAlloc for Watch {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the same conditions. With zeros, `dealloc` can read a block that was never written.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        for secret in SECRETS.try_read().map_or(&[][..], |secrets| *secrets) {
            // SAFETY: the whole block has a value.
            let bytes = unsafe { std::slice::from_raw_parts(block, layout.size()) };
            let count = bytes.windows(secret.len()).filter(|part| part == secret).count();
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
            let mut framed = false;
            let left = found(const { &[SECRET.as_bytes()] }, || {
                framed = frame(&value).map(Zeroizing::new).is_ok();
                let object = SecretObject::new().value("a", &json!(["b"])).text("secret", &secret);
                let outer = SecretObject::new().text("more", &secret).object("inner", object).finish();
                let texts = [json::spaced(&value), json::indented(&value, 2), json::canonical(&value)];
                drop((outer, texts.map(Zeroizing::new)));
            });
            assert_eq!(left, 0, "{end:?} {size}");
            assert!(framed || size > 20_000);
        }
    }
}

#[test]
#[cfg(unix)]
fn the_key_of_the_page_does_not_stay_in_memory() {
    use akdbx::local_https::TlsContext;
    use std::os::unix::fs::PermissionsExt;
    let mode = |mode| std::fs::Permissions::from_mode(mode);
    let folder = tempfile::Builder::new().permissions(mode(0o700)).tempdir().unwrap();
    let folder = folder.path().canonicalize().unwrap();
    let made = rcgen::generate_simple_self_signed(["localhost".to_owned()]).unwrap();
    let text: &'static str = made.signing_key.serialize_pem().leak();
    // The private number is in the middle of the DER bytes, and of their text.
    let der: &'static [u8] = made.signing_key.serialize_der().leak();
    let secrets: &'static [&'static [u8]] =
        vec![&der[40..60], &text.lines().nth(1).unwrap().as_bytes()[32..64]].leak();
    let [certificate, key, broken] =
        ["certificate.pem", "key.pem", "broken.pem"].map(|name| folder.join(name));
    std::fs::write(&certificate, made.cert.pem()).unwrap();
    std::fs::write(&broken, "").unwrap();
    std::fs::write(&key, text).unwrap();
    std::fs::set_permissions(&key, mode(0o600)).unwrap();
    let mut loaded = (false, true);
    let left = found(secrets, || {
        loaded = (TlsContext::load(&certificate, &key).is_ok(), TlsContext::load(&broken, &key).is_ok());
    });
    assert_eq!((left, loaded), (0, (true, false)));
}

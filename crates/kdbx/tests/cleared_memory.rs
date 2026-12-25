//! No block of memory still has text of a vault when it is given back.

use akdbx_kdbx::{Cipher, Document, Kdf, NewEntry, Vault};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

const PASSWORD: &str = "a-password-in-the-vault";
const TITLE: &str = "a-title-in-the-vault";

/// Counts the texts in each block at the moment when it is given back.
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
            let count =
                |text: &str| bytes.windows(text.len()).filter(|part| *part == text.as_bytes()).count();
            FOUND.fetch_add(count(PASSWORD) + count(TITLE), Ordering::Relaxed);
        }
        // SAFETY: the same conditions.
        unsafe { System.dealloc(block, layout) }
    }
}

fn watch<T>(what: &str, action: impl FnOnce() -> T) -> T {
    FOUND.store(0, Ordering::Relaxed);
    WATCHING.store(true, Ordering::Relaxed);
    let result = action();
    WATCHING.store(false, Ordering::Relaxed);
    assert_eq!(FOUND.load(Ordering::Relaxed), 0, "{what}");
    result
}

#[test]
fn text_of_a_vault_does_not_stay_in_memory() {
    let twice = PASSWORD.repeat(2);
    for major in [4, 3] {
        let mut vault =
            Vault::create(Some("p"), None, Cipher::Aes256, Kdf::Aes { rounds: 10 }, major).unwrap();
        let root = vault.root_group().unwrap();
        // Every letter of these notes becomes five in the file, so the block for the output has to grow.
        let notes = "&".repeat(500);
        watch("add", || {
            for _ in 0..200 {
                let (title, password, notes) = (TITLE, PASSWORD, Some(&*notes));
                vault.add_entry(root, NewEntry { title, password, notes, ..NewEntry::default() });
            }
        });
        let bytes = watch("save", || vault.save().unwrap());
        let mut vault = watch("open", || Vault::open(&bytes, Some("p"), None).unwrap());
        watch("clone", || drop(vault.clone()));
        let entry = vault.entries()[3];
        watch("edit", || {
            entry.save_history(&mut vault);
            entry.set_password(&mut vault, &twice);
            entry.set_password(&mut vault, "short");
            entry.set_field(&mut vault, "field", PASSWORD, Some(true));
        });
        watch("copy", || {
            let copy = vault.doc_mut().copy(entry.0);
            vault.doc_mut().discard(copy);
            drop(vault.doc().extract(entry.0));
        });
        watch("attributes", || {
            let document = vault.doc_mut();
            let node = document.root();
            document.set_attribute(node, "a", TITLE);
            document.set_attribute(node, "a", &twice);
            document.remove_attribute(node, "a");
        });
        watch("save and open", || drop(vault.save_and_open(&bytes).unwrap()));
        watch("end", || {
            entry.delete(&mut vault);
            drop(vault);
        });
    }
    let entries = format!("<b x='{PASSWORD}&amp;'>{TITLE}&lt;</b>").repeat(500);
    let (good, bad) = (format!("<a>{entries}</a>"), format!("<a>{entries}&unknown;</a>"));
    watch("parse", || {
        assert!(Document::parse(good.as_bytes()).is_ok());
        assert!(Document::parse(bad.as_bytes()).is_err());
    });
}

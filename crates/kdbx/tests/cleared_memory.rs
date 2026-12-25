//! No block of memory still has text of a vault when it is given back.

use aes::Aes256;
use aes::cipher::block_padding::NoPadding;
use aes::cipher::{BlockCipherEncrypt, BlockModeEncrypt, KeyInit, KeyIvInit};
use akdbx_kdbx::{Cipher, Document, Kdf, NewEntry, Vault, gunzip, gzip};
use sha2::{Digest, Sha256};
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::HashSet;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

const PASSWORD: &str = "a-password-in-the-vault";
const TITLE: &str = "a-title-in-the-vault";

/// Counts the texts in each block at the moment when it is given back.
struct Watch;

#[global_allocator]
static MEMORY: Watch = Watch;
static WATCHING: AtomicBool = AtomicBool::new(false);
static FOUND: AtomicUsize = AtomicUsize::new(0);
/// Parts of other data that must not stay, and which first two bytes they have.
static PARTS: OnceLock<(Vec<bool>, HashSet<[u8; PART]>)> = OnceLock::new();
const PART: usize = 12;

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
            if let Some((starts, parts)) = PARTS.get() {
                let is_part = |part: &&[u8; PART]| starts[start(part)] && parts.contains(*part);
                let found = bytes.array_windows().filter(is_part).count();
                FOUND.fetch_add(found, Ordering::Relaxed);
            }
        }
        // SAFETY: the same conditions.
        unsafe { System.dealloc(block, layout) }
    }
}

fn start(part: &[u8; PART]) -> usize {
    usize::from(part[0]) << 8 | usize::from(part[1])
}

fn watch<T>(what: &str, action: impl FnOnce() -> T) -> T {
    FOUND.store(0, Ordering::Relaxed);
    WATCHING.store(true, Ordering::Relaxed);
    let result = action();
    WATCHING.store(false, Ordering::Relaxed);
    assert_eq!(FOUND.load(Ordering::Relaxed), 0, "{what}");
    result
}

/// The same KDBX 3 file, encrypted with the same key (password `p`, 10 rounds), but with this content.
fn with_content(file: &[u8], content: &[u8]) -> Vec<u8> {
    let mut place = 12;
    let mut fields = vec![Vec::new(); 256];
    loop {
        let (kind, start) = (file[place], place + 3);
        place = start + usize::from(u16::from_le_bytes([file[place + 1], file[place + 2]]));
        fields[usize::from(kind)] = file[start..place].to_vec();
        if kind == 0 {
            break;
        }
    }
    let [master_seed, transform_seed, iv] = [4, 5, 7].map(|kind: usize| &fields[kind][..]);
    let transform = Aes256::new_from_slice(transform_seed).unwrap();
    let mut key = Sha256::digest(Sha256::digest("p"));
    for half in key.as_chunks_mut::<16>().0 {
        (0..10).for_each(|_| transform.encrypt_block(half.into()));
    }
    let key = Sha256::digest([master_seed, &Sha256::digest(key)].concat());
    let cipher = cbc::Encryptor::<Aes256>::new_from_slices(&key, iv).unwrap();
    [&file[..place], &cipher.encrypt_padded_vec::<NoPadding>(content)].concat()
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
        if major == 3 {
            let text = TITLE.repeat(16 * 20);
            for (what, end) in [("wrong padding", 0), ("wrong start", 16)] {
                let damaged = with_content(&bytes, &[text.as_bytes(), &[end; 16]].concat());
                watch(what, || assert!(Vault::open(&damaged, Some("p"), None).is_err()));
            }
        }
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

    // Data that packs well, a little and not at all, each long enough to fill every buffer.
    let mut number = 1u64;
    let mut any = || {
        number = number.wrapping_mul(0x5851_F42D_4C95_7F2D).wrapping_add(0x1405_7B7E_F767_814F);
        (number >> 32) as u8
    };
    let words: Vec<[u8; 9]> = (0..500).map(|_| std::array::from_fn(|_| any() | 1)).collect();
    let kinds: [Vec<u8>; 3] = [
        (0..20_000).flat_map(|_| words[usize::from(any())]).collect(),
        (0..200_000).map(|_| any() % 60 + b'0').collect(),
        (0..200_000).map(|_| any()).collect(),
    ];
    let packed = kinds.each_ref().map(|data| gzip(data));
    let parts = |data: &[u8]| -> Vec<[u8; PART]> { data.as_chunks().0.iter().copied().step_by(8).collect() };
    let all = kinds.iter().map(Vec::as_slice).chain(packed.iter().map(|data| &**data)).flat_map(parts);
    let all: HashSet<_> = all.collect();
    let mut starts = vec![false; 1 << 16];
    all.iter().for_each(|part| starts[start(part)] = true);
    PARTS.set((starts, all)).unwrap();
    for (data, packed) in kinds.iter().zip(&packed) {
        let result = watch("pack", || gzip(data));
        assert!(*result == **packed);
        let result = watch("unpack", || gunzip(packed).unwrap());
        assert!(*result == *data);
        watch("unpack damaged data", || assert!(gunzip(&packed[..packed.len() - 9]).is_err()));
        for place in (20..packed.len() - 8).step_by(packed.len() / 60) {
            let mut damaged = packed.to_vec();
            damaged[place] ^= 0x55;
            watch("unpack data with damage inside", || drop(gunzip(&damaged)));
        }
        let two = [&packed[..], packed].concat();
        let result = watch("unpack two members", || gunzip(&two).unwrap());
        assert!(result.len() == 2 * data.len());
    }
}

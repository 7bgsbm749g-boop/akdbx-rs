//! Argon2d and Argon2id, RFC 9106, for a key of 32 bytes.
//!
//! The key derivation is nearly all of the time to open a vault, so this code is written for its speed: the lanes run
//! on threads of their own, a processor with AVX2 mixes sixteen words at a time, the memory has large pages where the
//! system offers them, and the next block is on its way from memory before it is needed.

use crate::Error;
use blake2::{Blake2b256, Blake2b512, Digest};
use std::alloc::{Layout, alloc, dealloc};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, PoisonError};
#[cfg(target_os = "linux")]
use std::time::Duration;
use zeroize::Zeroizing;

const WORDS: usize = 128;
const BYTES: usize = 8 * WORDS;
const KEY_BYTES: usize = 32;
/// The parts of a pass. A part of one lane reads only finished parts of the others.
const SLICES: u64 = 4;
/// The size of a large page, and the alignment that it needs.
const LARGE_PAGE: usize = 2 << 20;
/// The allocators of Linux and Windows can keep a free block of less than this for later, and give a larger one back to
/// the system. Others keep larger ones too.
const KEPT: usize = if cfg!(any(target_os = "linux", windows)) { 32 << 20 } else { usize::MAX };

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Argon2d: every address depends on the password.
    D,
    /// Argon2id: the addresses of the first half pass do not.
    Id,
}

/// The parameters of the standard, with the memory in KiB.
#[derive(Clone, Copy, Debug)]
pub struct Parameters {
    pub kind: Kind,
    /// Version 1.0 (`0x10`) or 1.3 (`0x13`).
    pub version: u32,
    pub iterations: u32,
    pub memory: u32,
    pub lanes: u32,
}

impl Parameters {
    /// The limits of the standard.
    fn valid(&self, password: &[u8], salt: &[u8]) -> bool {
        matches!(self.version, 0x10 | 0x13)
            && self.iterations >= 1
            && (1..1 << 24).contains(&self.lanes)
            && self.memory >= 8 * self.lanes
            && u32::try_from(password.len()).is_ok()
            && salt.len() >= 8
            && u32::try_from(salt.len()).is_ok()
    }
}

#[derive(Clone)]
#[repr(C, align(64))]
struct Block([u64; WORDS]);

const ZERO: Block = Block([0; WORDS]);

/// Mix two blocks into a third one, `out = G(left, right)`, or `out ^= G(left, right)`. The callback gets the first
/// word of the new block as soon as it is known. All pointers are valid, and nobody else uses `out`.
type Compress =
    unsafe fn(left: *const Block, right: *const Block, out: *mut Block, xor: bool, first: &dyn Fn(u64));

/// The memory of one derivation. It starts without a value: a block is written before it is read.
struct Memory {
    blocks: NonNull<Block>,
    layout: Layout,
    /// The nanoseconds that slow first uses of large pages took.
    #[cfg(target_os = "linux")]
    slow: AtomicU64,
}

/// The first use of a large page takes 0.1 ms. When no such page is free, the system can move other memory together to
/// make one, which takes milliseconds of the processor time of this thread.
#[cfg(target_os = "linux")]
const SLOW: Duration = Duration::from_millis(1);
/// After this much time in slow first uses, the rest of the memory gets small pages.
#[cfg(target_os = "linux")]
const PATIENCE: Duration = Duration::from_millis(50);

/// The time that this thread was on a processor. Other programs of this system that take the processor do not count.
#[cfg(target_os = "linux")]
fn processor_time() -> Duration {
    let time = rustix::time::clock_gettime(rustix::time::ClockId::ThreadCPUTime);
    Duration::try_from(time).unwrap_or_default()
}

impl Memory {
    fn new(blocks: usize) -> Result<Memory, Error> {
        let size = blocks.checked_mul(BYTES).ok_or(Error::System)?;
        let align = if size >= LARGE_PAGE { LARGE_PAGE } else { align_of::<Block>() };
        let layout = Layout::from_size_align(size, align).map_err(|_| Error::System)?;
        // SAFETY: the size is not zero, because there are at least eight blocks.
        let start = unsafe { alloc(layout) };
        // A header can ask for more memory than there is. This must not end the process.
        let blocks = NonNull::new(start.cast()).ok_or(Error::System)?;
        let memory = Memory {
            blocks,
            layout,
            #[cfg(target_os = "linux")]
            slow: AtomicU64::new(0),
        };
        // Without large pages, the processor looks up the address of nearly every block in the page tables.
        #[cfg(target_os = "linux")]
        memory.advise(rustix::mm::Advice::LinuxHugepage);
        Ok(memory)
    }

    #[cfg(target_os = "linux")]
    fn advise(&self, advice: rustix::mm::Advice) {
        let size = self.layout.size() / LARGE_PAGE * LARGE_PAGE;
        if size > 0 {
            // SAFETY: the range is a part of this allocation, and the advice does not change its content.
            let _ = unsafe { rustix::mm::madvise(self.blocks.as_ptr().cast(), size, advice) };
        }
    }

    /// Use the page of a block for the first time, when the block is the first one of a large page.
    ///
    /// SAFETY: the block is in this memory, it has no value yet, and nobody else uses it.
    #[inline]
    unsafe fn begin_page(&self, block: *mut Block) {
        #[cfg(target_os = "linux")]
        if block.addr().is_multiple_of(LARGE_PAGE) {
            // SAFETY: the caller has the block for itself.
            self.first_use(|| unsafe { block.cast::<u8>().write_volatile(0) });
        }
        #[cfg(not(target_os = "linux"))]
        let _ = block;
    }

    #[cfg(target_os = "linux")]
    fn first_use(&self, touch: impl FnOnce()) {
        let start = processor_time();
        touch();
        self.count(processor_time().saturating_sub(start));
    }

    #[cfg(target_os = "linux")]
    fn count(&self, time: Duration) {
        if time < SLOW {
            return;
        }
        let time = time.as_nanos() as u64;
        let before = self.slow.fetch_add(time, Ordering::Relaxed);
        let patience = PATIENCE.as_nanos() as u64;
        if before <= patience && before + time > patience {
            self.advise(rustix::mm::Advice::LinuxNoHugepage);
        }
    }
}

impl Drop for Memory {
    fn drop(&mut self) {
        // SAFETY: allocated with this layout, and no thread uses it any more.
        unsafe {
            // The key can be calculated again from these blocks.
            if self.layout.size() < KEPT {
                for block in 0..self.layout.size() / BYTES {
                    self.blocks.add(block).write_volatile(ZERO);
                }
            }
            dealloc(self.blocks.as_ptr().cast(), self.layout);
        }
    }
}

/// Derive a key.
pub fn derive(parameters: Parameters, password: &[u8], salt: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    derive_with(parameters, password, salt, threads as u64)
}

fn derive_with(
    parameters: Parameters,
    password: &[u8],
    salt: &[u8],
    threads: u64,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    if !parameters.valid(password, salt) {
        return Err(Error::Unsupported);
    }
    let Parameters { kind, version, iterations, memory, lanes } = parameters;
    let length = u64::from(memory) / (SLICES * u64::from(lanes)) * SLICES;
    let blocks = usize::try_from(length * u64::from(lanes)).map_err(|_| Error::System)?;
    let space = Memory::new(blocks)?;
    let fill = Fill { parameters, length, memory: &space, compress: fastest() };

    let mut hash = Blake2b512::new();
    let kind = if kind == Kind::Id { 2 } else { 0 };
    for value in [lanes, KEY_BYTES as u32, memory, iterations, version, kind] {
        hash.update(value.to_le_bytes());
    }
    for value in [password, salt, b"", b""] {
        hash.update((value.len() as u32).to_le_bytes());
        hash.update(value);
    }
    let start = Zeroizing::new(hash.finalize().to_vec());
    for lane in 0..lanes {
        for column in 0..2u32 {
            let block = first_block(&start, column, lane);
            let place = fill.block(lane.into(), column.into());
            // SAFETY: a lane has at least eight blocks, and no other thread runs yet.
            unsafe {
                space.begin_page(place);
                place.write(block);
            }
        }
    }
    fill.run(threads);

    let mut last = Zeroizing::new([0; WORDS]);
    for lane in 0..u64::from(lanes) {
        // SAFETY: every block has a value now, and all threads ended.
        let block = unsafe { &*fill.block(lane, length - 1) };
        for (word, other) in last.iter_mut().zip(&block.0) {
            *word ^= other;
        }
    }
    let mut hash = Blake2b256::new();
    hash.update((KEY_BYTES as u32).to_le_bytes());
    for word in *last {
        hash.update(word.to_le_bytes());
    }
    Ok(Zeroizing::new(hash.finalize().to_vec()))
}

/// The hash of the standard with an output of a block: the first half of each of 30 hashes, then the last one.
fn first_block(start: &[u8], column: u32, lane: u32) -> Block {
    let mut hash = Blake2b512::new();
    hash.update((BYTES as u32).to_le_bytes());
    hash.update(start);
    hash.update(column.to_le_bytes());
    hash.update(lane.to_le_bytes());
    let mut last = hash.finalize();
    let mut bytes = Zeroizing::new([0; BYTES]);
    let (parts, end) = bytes.split_at_mut(BYTES - 64);
    for part in parts.as_chunks_mut::<32>().0 {
        part.copy_from_slice(&last[..32]);
        last = Blake2b512::digest(last);
    }
    end.copy_from_slice(&last);
    let mut block = ZERO;
    for (word, bytes) in block.0.iter_mut().zip(bytes.as_chunks().0) {
        *word = u64::from_le_bytes(*bytes);
    }
    block
}

struct Fill<'a> {
    parameters: Parameters,
    /// The blocks of one lane.
    length: u64,
    memory: &'a Memory,
    compress: Compress,
}

// SAFETY: the threads agree on who writes each block, see `run`.
unsafe impl Sync for Fill<'_> {}

/// The number of the segments that are done.
#[derive(Default)]
struct Done {
    count: AtomicU64,
    sleeping: Mutex<()>,
    slice: Condvar,
}

impl Done {
    /// The lanes of a slice end at nearly the same time, so look for a moment before the thread sleeps.
    const TURNS: u32 = 2000;

    fn wait(&self, count: u64) {
        let is_done = || self.count.load(Ordering::Acquire) >= count;
        for _ in 0..Self::TURNS {
            if is_done() {
                return;
            }
            std::hint::spin_loop();
        }
        let mut sleeping = self.sleeping.lock().unwrap_or_else(PoisonError::into_inner);
        while !is_done() {
            sleeping = self.slice.wait(sleeping).unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// One more segment of a slice with this many. The last one wakes the threads that wait for the slice.
    fn add(&self, slice: u64) {
        if (self.count.fetch_add(1, Ordering::Release) + 1).is_multiple_of(slice) {
            // A thread between its last look and its sleep has the lock.
            drop(self.sleeping.lock().unwrap_or_else(PoisonError::into_inner));
            self.slice.notify_all();
        }
    }
}

/// One part of one lane.
#[derive(Clone, Copy)]
struct Segment {
    pass: u64,
    slice: u64,
    lane: u64,
}

impl Fill<'_> {
    fn block(&self, lane: u64, column: u64) -> *mut Block {
        // SAFETY: the lane and the column are inside the allocation.
        unsafe { self.memory.blocks.as_ptr().add((lane * self.length + column) as usize) }
    }

    /// Fill the memory with some threads, which take the segments in order. A segment can start when every one of the
    /// slices before it is done, whichever thread did them. So a thread that has to wait for a processor delays only
    /// the segment that it has.
    fn run(&self, threads: u64) {
        let lanes = u64::from(self.parameters.lanes);
        let total = u64::from(self.parameters.iterations) * SLICES * lanes;
        let next = AtomicU64::new(0);
        let done = Done::default();
        let work = || loop {
            let number = next.fetch_add(1, Ordering::Relaxed);
            if number >= total {
                return;
            }
            done.wait(number / lanes * lanes);
            let slice = number / lanes;
            // SAFETY: every slice before this one is done, and no other thread has this segment.
            unsafe {
                self.segment(Segment { pass: slice / SLICES, slice: slice % SLICES, lane: number % lanes })
            };
            done.add(lanes);
        };
        std::thread::scope(|scope| {
            for _ in 1..threads.min(lanes) {
                // Without another thread, this one does all the work.
                let _ =
                    std::thread::Builder::new().name("key derivation".to_owned()).spawn_scoped(scope, work);
            }
            work();
        });
    }

    /// SAFETY: the slices before this one are done, and only this call writes the segment.
    unsafe fn segment(&self, segment: Segment) {
        let Segment { pass, slice, lane } = segment;
        let size = self.length / SLICES;
        let independent = self.parameters.kind == Kind::Id && pass == 0 && slice < SLICES / 2;
        let xor = pass > 0 && self.parameters.version != 0x10;
        let mut addresses = Addresses::new(self, segment);
        let first = if pass == 0 && slice == 0 { 2 } else { 0 };
        let start = slice * size;
        let before = |column: u64| if column == 0 { self.length - 1 } else { column - 1 };
        // SAFETY: the block before is done: it is in this segment, or in a slice before it.
        let mut word = unsafe { (*self.block(lane, before(start + first))).0[0] };
        for index in first..size {
            let pseudo = if independent { addresses.get(index) } else { word };
            let other = self.reference(segment, index, pseudo);
            let column = start + index;
            // SAFETY: `reference` gives only blocks that are done, and the new block belongs to this segment. In the first
            // pass it has no value yet.
            unsafe {
                if pass == 0 {
                    self.memory.begin_page(self.block(lane, column));
                }
                (self.compress)(
                    self.block(lane, before(column)),
                    other,
                    self.block(lane, column),
                    xor,
                    &|word| {
                        if !independent && index + 1 < size {
                            prefetch(self.reference(segment, index + 1, word));
                        }
                    },
                );
                word = (*self.block(lane, column)).0[0];
            }
        }
    }

    /// The block that a pseudo-random word selects for a place in a segment.
    fn reference(&self, segment: Segment, index: u64, pseudo: u64) -> *const Block {
        let Segment { pass, slice, lane } = segment;
        let size = self.length / SLICES;
        let other = (pseudo >> 32) % u64::from(self.parameters.lanes);
        let other = if pass == 0 && slice == 0 { lane } else { other };
        let finished = if pass == 0 { slice * size } else { self.length - size };
        // In its own lane also the blocks of this segment. In another lane not the one that the first block follows.
        let area = if other == lane { finished + index - 1 } else { finished - u64::from(index == 0) };
        let low = pseudo & 0xFFFF_FFFF;
        let distance = (area * ((low * low) >> 32)) >> 32;
        let start = if pass == 0 { 0 } else { (slice + 1) * size };
        self.block(other, (start + area - 1 - distance) % self.length)
    }
}

/// The addresses that do not depend on the password.
struct Addresses {
    compress: Compress,
    input: Block,
    block: Block,
}

impl Addresses {
    fn new(fill: &Fill, segment: Segment) -> Addresses {
        let mut input = ZERO;
        let blocks = fill.length * u64::from(fill.parameters.lanes);
        let passes = u64::from(fill.parameters.iterations);
        input.0[..6].copy_from_slice(&[segment.pass, segment.lane, segment.slice, blocks, passes, 2]);
        Addresses { compress: fill.compress, input, block: ZERO }
    }

    fn get(&mut self, index: u64) -> u64 {
        let number = index / WORDS as u64 + 1;
        if self.input.0[6] != number {
            self.input.0[6] = number;
            let mut half = ZERO;
            // SAFETY: these are separate blocks of this function.
            unsafe {
                (self.compress)(&ZERO, &self.input, &mut half, false, &|_| {});
                (self.compress)(&ZERO, &half, &mut self.block, false, &|_| {});
            }
        }
        self.block.0[index as usize % WORDS]
    }
}

/// Bring a block near the processor.
fn prefetch(block: *const Block) {
    #[cfg(target_arch = "x86_64")]
    for line in 0..BYTES / 64 {
        use std::arch::x86_64::{_MM_HINT_T0, _mm_prefetch};
        // SAFETY: a hint that never faults.
        unsafe { _mm_prefetch::<_MM_HINT_T0>(block.cast::<i8>().wrapping_add(64 * line)) };
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = block;
}

fn fastest() -> Compress {
    #[cfg(target_arch = "x86_64")]
    if is_x86_feature_detected!("avx2") {
        return avx2::compress;
    }
    compress
}

#[inline(always)]
fn mix(words: &mut [u64; WORDS], [a, b, c, d]: [usize; 4]) {
    let step = |x: u64, y: u64| {
        x.wrapping_add(y).wrapping_add(2u64.wrapping_mul((x & 0xFFFF_FFFF) * (y & 0xFFFF_FFFF)))
    };
    for (first, second) in [(32, 24), (16, 63)] {
        words[a] = step(words[a], words[b]);
        words[d] = (words[d] ^ words[a]).rotate_right(first);
        words[c] = step(words[c], words[d]);
        words[b] = (words[b] ^ words[c]).rotate_right(second);
    }
}

/// The round of BLAKE2b with multiplications, over sixteen words.
#[inline(always)]
fn round(words: &mut [u64; WORDS], at: impl Fn(usize) -> usize) {
    for column in 0..4 {
        mix(words, [at(column), at(4 + column), at(8 + column), at(12 + column)]);
    }
    for column in 0..4 {
        mix(
            words,
            [at(column), at(4 + (column + 1) % 4), at(8 + (column + 2) % 4), at(12 + (column + 3) % 4)],
        );
    }
}

/// SAFETY: see [`Compress`].
unsafe fn compress(left: *const Block, right: *const Block, out: *mut Block, xor: bool, first: &dyn Fn(u64)) {
    // SAFETY: the caller gives valid blocks.
    let (left, right) = unsafe { (&*left, &*right) };
    let mut words = left.0;
    for (word, other) in words.iter_mut().zip(&right.0) {
        *word ^= other;
    }
    let mut result = words;
    if xor {
        // SAFETY: with `xor`, the block has a value already.
        for (word, old) in result.iter_mut().zip(unsafe { &(*out).0 }) {
            *word ^= old;
        }
    }
    for row in 0..8 {
        round(&mut words, |word| 16 * row + word);
    }
    for column in 0..8 {
        round(&mut words, |word| 16 * (word / 2) + 2 * column + word % 2);
        if column == 0 {
            first(words[0] ^ result[0]);
        }
    }
    for (word, other) in result.iter_mut().zip(&words) {
        *word ^= other;
    }
    // SAFETY: nobody else uses this block.
    unsafe { out.write(Block(result)) };
}

#[cfg(target_arch = "x86_64")]
mod avx2 {
    use super::Block;
    use std::arch::x86_64::*;

    const VECTORS: usize = 32;
    /// Four words of each of several rounds that run at the same time. The processor starts the next step of one while
    /// it waits for the others.
    type Group = [__m256i; GROUP];
    const GROUP: usize = 4;

    #[inline]
    #[target_feature(enable = "avx2")]
    fn add(a: &mut Group, b: &Group) {
        for (a, b) in a.iter_mut().zip(b) {
            let product = _mm256_mul_epu32(*a, *b);
            *a = _mm256_add_epi64(_mm256_add_epi64(*a, *b), _mm256_add_epi64(product, product));
        }
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    fn xor(a: &mut Group, b: &Group) {
        for (a, b) in a.iter_mut().zip(b) {
            *a = _mm256_xor_si256(*a, *b);
        }
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    fn mix(a: &mut Group, b: &mut Group, c: &mut Group, d: &mut Group) {
        let by_24 = _mm256_setr_epi8(
            3, 4, 5, 6, 7, 0, 1, 2, 11, 12, 13, 14, 15, 8, 9, 10, 3, 4, 5, 6, 7, 0, 1, 2, 11, 12, 13, 14, 15,
            8, 9, 10,
        );
        let by_16 = _mm256_setr_epi8(
            2, 3, 4, 5, 6, 7, 0, 1, 10, 11, 12, 13, 14, 15, 8, 9, 2, 3, 4, 5, 6, 7, 0, 1, 10, 11, 12, 13, 14,
            15, 8, 9,
        );
        add(a, b);
        xor(d, a);
        *d = d.map(|x| _mm256_shuffle_epi32::<0b10_11_00_01>(x));
        add(c, d);
        xor(b, c);
        *b = b.map(|x| _mm256_shuffle_epi8(x, by_24));
        add(a, b);
        xor(d, a);
        *d = d.map(|x| _mm256_shuffle_epi8(x, by_16));
        add(c, d);
        xor(b, c);
        *b = b.map(|x| _mm256_xor_si256(_mm256_srli_epi64::<63>(x), _mm256_add_epi64(x, x)));
    }

    #[inline]
    #[target_feature(enable = "avx2")]
    fn rows(words: &mut [__m256i; VECTORS], at: usize) {
        let group = |words: &[__m256i; VECTORS], vector: usize| {
            std::array::from_fn(|row| words[at + 4 * row + vector])
        };
        let (mut a, mut b, mut c, mut d): (Group, Group, Group, Group) =
            (group(words, 0), group(words, 1), group(words, 2), group(words, 3));
        mix(&mut a, &mut b, &mut c, &mut d);
        b = b.map(|x| _mm256_permute4x64_epi64::<0b00_11_10_01>(x));
        c = c.map(|x| _mm256_permute4x64_epi64::<0b01_00_11_10>(x));
        d = d.map(|x| _mm256_permute4x64_epi64::<0b10_01_00_11>(x));
        mix(&mut a, &mut b, &mut c, &mut d);
        b = b.map(|x| _mm256_permute4x64_epi64::<0b10_01_00_11>(x));
        c = c.map(|x| _mm256_permute4x64_epi64::<0b01_00_11_10>(x));
        d = d.map(|x| _mm256_permute4x64_epi64::<0b00_11_10_01>(x));
        for row in 0..GROUP {
            let at = at + 4 * row;
            (words[at], words[at + 1], words[at + 2], words[at + 3]) = (a[row], b[row], c[row], d[row]);
        }
    }

    /// Two columns of eight pairs of words are in one vector of each row. A group has the first and the second half.
    #[inline]
    #[target_feature(enable = "avx2")]
    fn columns(words: &mut [__m256i; VECTORS], at: usize) {
        let group = |words: &[__m256i; VECTORS], row: usize| -> Group {
            std::array::from_fn(|place| words[at + place / 2 + 4 * (row + place % 2)])
        };
        let (mut a, mut b, mut c, mut d) =
            (group(words, 0), group(words, 2), group(words, 4), group(words, 6));
        // The second word of this half and the first word of the other one, in both columns.
        let after = |x: Group| -> Group {
            std::array::from_fn(|place| _mm256_alignr_epi8::<8>(x[place ^ 1], x[place]))
        };
        let swap = |x: Group| -> Group { std::array::from_fn(|place| x[place ^ 1]) };
        mix(&mut a, &mut b, &mut c, &mut d);
        b = after(b);
        c = swap(c);
        d = swap(after(d));
        mix(&mut a, &mut b, &mut c, &mut d);
        b = swap(after(b));
        c = swap(c);
        d = after(d);
        for place in 0..GROUP {
            let at = at + place / 2 + 4 * (place % 2);
            (words[at], words[at + 8], words[at + 16], words[at + 24]) =
                (a[place], b[place], c[place], d[place]);
        }
    }

    /// SAFETY: see [`super::Compress`]; the processor has AVX2.
    pub unsafe fn compress(
        left: *const Block,
        right: *const Block,
        out: *mut Block,
        xor: bool,
        first: &dyn Fn(u64),
    ) {
        // SAFETY: the same conditions.
        unsafe { mixed(left, right, out, xor, first) }
    }

    #[target_feature(enable = "avx2")]
    unsafe fn mixed(
        left: *const Block,
        right: *const Block,
        out: *mut Block,
        xor: bool,
        first: &dyn Fn(u64),
    ) {
        // SAFETY: a block is 32 vectors with their alignment. With `xor`, the third block has a value too.
        let load =
            |block: *const Block, vector| unsafe { _mm256_load_si256(block.cast::<__m256i>().add(vector)) };
        let mut words: [__m256i; VECTORS] =
            std::array::from_fn(|vector| _mm256_xor_si256(load(left, vector), load(right, vector)));
        let mut result = words;
        if xor {
            for (vector, value) in result.iter_mut().enumerate() {
                *value = _mm256_xor_si256(*value, load(out, vector));
            }
        }
        for at in (0..VECTORS).step_by(4 * GROUP) {
            rows(&mut words, at);
        }
        for at in (0..4).step_by(GROUP / 2) {
            columns(&mut words, at);
            if at == 0 {
                first(_mm256_extract_epi64::<0>(_mm256_xor_si256(words[0], result[0])) as u64);
            }
        }
        for vector in 0..VECTORS {
            let value = _mm256_xor_si256(result[vector], words[vector]);
            // SAFETY: nobody else uses this block.
            unsafe { _mm256_store_si256(out.cast::<__m256i>().add(vector), value) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Numbers that are the same in every run.
    struct Numbers(u64);

    impl Numbers {
        fn below(&mut self, limit: u32) -> u32 {
            self.0 = self.0.wrapping_mul(0x5851_F42D_4C95_7F2D).wrapping_add(0x1405_7B7E_F767_814F);
            ((self.0 >> 33) % u64::from(limit)) as u32
        }

        fn bytes(&mut self, length: u32) -> Vec<u8> {
            (0..length).map(|_| self.below(256) as u8).collect()
        }
    }

    fn other(parameters: Parameters, password: &[u8], salt: &[u8]) -> Vec<u8> {
        let Parameters { kind, version, iterations, memory, lanes } = parameters;
        let kind =
            if kind == Kind::Id { ::argon2::Algorithm::Argon2id } else { ::argon2::Algorithm::Argon2d };
        let version = ::argon2::Version::try_from(version).unwrap();
        let mut key = vec![0; KEY_BYTES];
        ::argon2::Argon2::new(
            kind,
            version,
            ::argon2::Params::new(memory, iterations, lanes, Some(32)).unwrap(),
        )
        .hash_password_into(password, salt, &mut key)
        .unwrap();
        key
    }

    #[test]
    fn a_key_is_the_same_as_from_another_implementation() {
        let mut numbers = Numbers(1);
        for round in 0..200 {
            let lanes = 1 + numbers.below(9);
            let parameters = Parameters {
                kind: if numbers.below(2) == 0 { Kind::D } else { Kind::Id },
                version: if numbers.below(3) == 0 { 0x10 } else { 0x13 },
                iterations: 1 + numbers.below(4),
                // Most of them have a segment of a few blocks, and some more than the addresses of one block.
                memory: 8 * lanes + numbers.below(if round % 10 == 0 { 6000 } else { 200 }),
                lanes,
            };
            let length = numbers.below(80);
            let password = numbers.bytes(length);
            let length = 8 + numbers.below(80);
            let salt = numbers.bytes(length);
            let threads = 1 + u64::from(numbers.below(4));
            let key = derive_with(parameters, &password, &salt, threads).unwrap();
            assert_eq!(*key, other(parameters, &password, &salt), "{parameters:?}");
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn slow_large_pages_are_given_up() {
        if !std::path::Path::new("/sys/kernel/mm/transparent_hugepage").exists() {
            return;
        }
        let memory = Memory::new(16 << 10).unwrap();
        // The flags of the mapping with the second large page.
        let has = |flag: &str| {
            let place = memory.blocks.addr().get() + LARGE_PAGE;
            let mappings = std::fs::read_to_string("/proc/self/smaps").unwrap();
            let mut inside = false;
            for line in mappings.lines() {
                let range = line.split(' ').next().unwrap().split_once('-');
                let number = |text| usize::from_str_radix(text, 16).ok();
                if let Some((start, end)) = range.and_then(|(start, end)| number(start).zip(number(end))) {
                    inside = (start..end).contains(&place);
                } else if inside && let Some(flags) = line.strip_prefix("VmFlags:") {
                    return flags.split(' ').any(|other| other == flag);
                }
            }
            unreachable!()
        };
        assert!(has("hg"));
        // Quick ones and waits do not count.
        memory.first_use(|| std::thread::sleep(2 * PATIENCE));
        memory.count(SLOW - Duration::from_nanos(1));
        memory.count(PATIENCE);
        assert!(has("hg") && !has("nh"));
        memory.count(SLOW);
        assert!(has("nh") && !has("hg"));
    }

    #[test]
    fn a_key_is_the_same_as_from_the_reference_library() {
        for (kind, version, iterations, memory, lanes, expected) in [
            (Kind::D, 0x13, 2, 64, 1, "f920d95538648465abeeba6ae06ea532ed26df314aff60150237d8fe116f62cd"),
            (Kind::D, 0x10, 3, 100, 2, "2bc84b411560d5f509d273458bdacbe54cbd5a5fe5133b92193887ca30faae5e"),
            (Kind::Id, 0x13, 2, 200, 3, "1bf79fc07bcbed37d9653365f4f972ff3e5f9131191e53f2b1c23bda1d7be15c"),
            (Kind::Id, 0x13, 1, 1100, 2, "c17cb5d42582a14b5bf33a47935a4f344180e66675fbb2b41bf9e82603763247"),
            (Kind::Id, 0x10, 2, 32, 4, "2b3439467cb8b1a9dcb3d09da87c3d726b9bd55ec578d2c0460b0bdaf9d819eb"),
        ] {
            let parameters = Parameters { kind, version, iterations, memory, lanes };
            let key = derive(parameters, b"password", b"somesalt").unwrap();
            let key: String = key.iter().map(|byte| format!("{byte:02x}")).collect();
            assert_eq!(key, expected, "{parameters:?}");
        }
    }

    #[test]
    fn every_way_to_mix_two_blocks_gives_the_same_block() {
        let mut numbers = Numbers(2);
        for _ in 0..200 {
            let mut block = || {
                let mut block = ZERO;
                block.0.fill_with(|| {
                    u64::from(numbers.below(1 << 31)) << 33 ^ u64::from(numbers.below(1 << 31)) << 7
                });
                block
            };
            let (left, right, old) = (block(), block(), block());
            for xor in [false, true] {
                let mix = |mix: Compress| {
                    let (mut out, first) = (old.clone(), std::cell::Cell::new(0));
                    // SAFETY: separate blocks, and `fastest` checks the processor.
                    unsafe { mix(&left, &right, &mut out, xor, &|word| first.set(word)) };
                    assert_eq!(first.get(), out.0[0]);
                    out.0
                };
                assert_eq!(mix(compress), mix(fastest()));
            }
        }
    }

    #[test]
    fn parameters_outside_the_standard_give_an_error() {
        let good = Parameters { kind: Kind::D, version: 0x13, iterations: 1, memory: 16, lanes: 2 };
        assert!(derive(good, b"", b"12345678").is_ok());
        assert!(matches!(derive(good, b"", b"1234567"), Err(Error::Unsupported)));
        for bad in [
            Parameters { version: 0x12, ..good },
            Parameters { iterations: 0, ..good },
            Parameters { memory: 15, ..good },
            Parameters { lanes: 0, ..good },
            Parameters { lanes: 1 << 24, memory: u32::MAX, ..good },
            Parameters { lanes: u32::MAX, memory: u32::MAX, ..good },
        ] {
            assert!(matches!(derive(bad, b"", b"12345678"), Err(Error::Unsupported)), "{bad:?}");
        }
    }
}

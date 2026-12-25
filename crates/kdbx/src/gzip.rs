//! gzip for the text of a vault.
//!
//! The memory of zlib holds parts of the text and of the packed data. zlib gives it back without clearing it, so it gets
//! its memory from here.

use crate::Error;
use crate::xml::Output;
use libz_rs_sys::{
    Z_BUF_ERROR, Z_DEFAULT_STRATEGY, Z_DEFLATED, Z_FINISH, Z_NO_FLUSH, Z_OK, Z_STREAM_END, deflate,
    deflateEnd, deflateInit2_, inflate, inflateEnd, inflateInit2_, inflateReset, z_stream, z_streamp,
    zlibVersion,
};
use std::alloc::{Layout, alloc, dealloc};
use std::ffi::{c_int, c_uint, c_void};
use std::mem::MaybeUninit;
use std::ptr::null_mut;
use zeroize::{Zeroize, Zeroizing};

/// A window of 32 KB, and the header and the checksum of gzip.
const WINDOW_BITS: c_int = 15 + 16;
const MEMORY_LEVEL: c_int = 8;
/// For the identifiers and passwords of a vault, a higher level takes more time and saves nothing.
const LEVEL: c_int = 5;
/// The least room for the next part of the output.
const ROOM: usize = 64 << 10;
/// zlib copies whole vectors, so it can write a part of one behind the end of its output.
const BEHIND: usize = 256;

/// Memory for zlib comes in units with the alignment of `malloc`. The first one holds the number of all of them.
type Unit = u128;

fn units(count: usize) -> Option<Layout> {
    Layout::array::<Unit>(count).ok()
}

unsafe extern "C" fn allocate(_: *mut c_void, items: c_uint, size: c_uint) -> *mut c_void {
    let count = (items as usize).checked_mul(size as usize).map(|size| size.div_ceil(size_of::<Unit>()) + 1);
    let Some((count, layout)) = count.and_then(|count| Some((count, units(count)?))) else {
        return null_mut();
    };
    // SAFETY: the layout has at least one unit, and the first one is inside the block.
    unsafe {
        let block = alloc(layout).cast::<Unit>();
        if block.is_null() {
            return null_mut();
        }
        block.write(count as Unit);
        block.add(1).cast()
    }
}

unsafe extern "C" fn release(_: *mut c_void, block: *mut c_void) {
    if block.is_null() {
        return;
    }
    // SAFETY: the block comes from `allocate`, and zlib does not use it any more.
    unsafe {
        let block = block.cast::<Unit>().sub(1);
        let count = block.read() as usize;
        std::slice::from_raw_parts_mut(block.cast::<MaybeUninit<Unit>>(), count).zeroize();
        if let Some(layout) = units(count) {
            dealloc(block.cast(), layout);
        }
    }
}

/// A running compression or decompression of one text.
struct Stream<'a> {
    /// In a place of its own: other versions of zlib keep the address.
    raw: Box<z_stream>,
    /// What zlib did not get yet: it counts the bytes of one call in 32 bits.
    rest: &'a [u8],
    end: unsafe extern "C" fn(z_streamp) -> c_int,
}

impl Drop for Stream<'_> {
    fn drop(&mut self) {
        // SAFETY: the stream was started, and this is its end.
        unsafe { (self.end)(&mut *self.raw) };
    }
}

impl<'a> Stream<'a> {
    fn new(
        data: &'a [u8],
        start: impl FnOnce(z_streamp) -> c_int,
        end: unsafe extern "C" fn(z_streamp) -> c_int,
    ) -> Option<Stream<'a>> {
        let mut raw =
            Box::new(z_stream { zalloc: Some(allocate), zfree: Some(release), ..z_stream::default() });
        // A stream that did not start has no memory to give back.
        (start(&mut *raw) == Z_OK).then(|| Stream { raw, rest: data, end })
    }

    /// Whether zlib has read everything.
    fn is_empty(&self) -> bool {
        self.rest.is_empty() && self.raw.avail_in == 0
    }

    /// Run one step into the room of the output, and return its result.
    fn step(&mut self, output: &mut Output, step: unsafe extern "C" fn(z_streamp, c_int) -> c_int) -> c_int {
        if self.raw.avail_in == 0 {
            let (next, rest) = self.rest.split_at(self.rest.len().min(1 << 30));
            (self.raw.next_in, self.raw.avail_in) = (next.as_ptr(), next.len() as c_uint);
            self.rest = rest;
        }
        let room = output.room();
        let length = room.len().min(1 << 30);
        (self.raw.next_out, self.raw.avail_out) = (room.as_mut_ptr().cast(), length as c_uint);
        // With all of the input and room for all of the output, the decompressor needs no window.
        let flush = if self.rest.is_empty() { Z_FINISH } else { Z_NO_FLUSH };
        // SAFETY: the stream was started. Its input lives as long as this value, and the output as long as this call.
        let result = unsafe { step(&mut *self.raw, flush) };
        // SAFETY: zlib wrote this much.
        unsafe { output.advance(length - self.raw.avail_out as usize, BEHIND) };
        result
    }
}

pub fn gunzip(data: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let start = |stream| {
        // SAFETY: the stream has its functions for memory, and all other fields are zero.
        unsafe { inflateInit2_(stream, WINDOW_BITS, zlibVersion(), size_of::<z_stream>() as c_int) }
    };
    let mut stream = Stream::new(data, start, inflateEnd).ok_or(Error::System)?;
    // The last four bytes are the length. A false one must not reserve much more than the data needs.
    let length = data.last_chunk().map_or(0, |bytes| u32::from_le_bytes(*bytes) as usize);
    let mut output = Output::default();
    output.try_reserve_exact(length.min(data.len().saturating_mul(64)) + 1).map_err(|_| Error::System)?;
    loop {
        match stream.step(&mut output, inflate) {
            Z_STREAM_END if stream.is_empty() => return Ok(output.finish()),
            Z_STREAM_END => {
                // One more member.
                // SAFETY: the stream was started.
                unsafe { inflateReset(&mut *stream.raw) };
            }
            Z_OK | Z_BUF_ERROR if stream.raw.avail_out == 0 => {
                output.try_reserve(ROOM).map_err(|_| Error::System)?;
            }
            Z_OK if !stream.is_empty() => {}
            _ => return Err(Error::Malformed),
        }
    }
}

pub fn gzip(data: &[u8]) -> Zeroizing<Vec<u8>> {
    let start = |stream| {
        // SAFETY: the stream has its functions for memory, and all other fields are zero.
        unsafe {
            deflateInit2_(
                stream,
                LEVEL,
                Z_DEFLATED,
                WINDOW_BITS,
                MEMORY_LEVEL,
                Z_DEFAULT_STRATEGY,
                zlibVersion(),
                size_of::<z_stream>() as c_int,
            )
        }
    };
    let mut stream = Stream::new(data, start, deflateEnd).expect("memory for the compressor");
    let mut output = Output::default();
    loop {
        output.try_reserve(ROOM).expect("memory for the packed data");
        match stream.step(&mut output, deflate) {
            Z_STREAM_END => return output.finish(),
            Z_OK | Z_BUF_ERROR => {}
            error => unreachable!("the compressor failed with {error}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::read::MultiGzDecoder;
    use flate2::{Compression, GzBuilder};
    use std::io::{Read, Write};

    fn number(state: &mut u64) -> usize {
        *state = state.wrapping_mul(0x5851_F42D_4C95_7F2D).wrapping_add(0x1405_7B7E_F767_814F);
        (*state >> 33) as usize
    }

    /// Data that packs well, a little or not at all.
    fn data(state: &mut u64, size: usize) -> Vec<u8> {
        let values = [1, 3, 60, 256][number(state) % 4];
        (0..size).map(|_| (number(state) % values) as u8).collect()
    }

    #[test]
    fn data_of_every_size_comes_back() {
        let state = &mut 1;
        for size in [0, 1, 2, 100, ROOM - 1, ROOM, ROOM + 1, 3 * ROOM, 1_000_000, 3_000_000] {
            let data = data(state, size);
            let packed = gzip(&data);
            assert!(*gunzip(&packed).unwrap() == data);
            let mut other = Vec::new();
            MultiGzDecoder::new(&**packed).read_to_end(&mut other).unwrap();
            assert!(other == data);
        }
        let spaces = vec![b' '; 3_000_000];
        assert!(*gunzip(&gzip(&spaces)).unwrap() == spaces);
    }

    #[test]
    fn good_and_damaged_members_give_the_same_as_another_decoder() {
        let state = &mut 2;
        let (mut good, mut bad) = (0, 0);
        for round in 0..3000 {
            let mut packed = Vec::new();
            for _ in 0..[1, 1, 1, 2, 3][round % 5] {
                let size = number(state) % 3000;
                let data = data(state, size);
                if !number(state).is_multiple_of(3) {
                    packed.extend_from_slice(&gzip(&data));
                    continue;
                }
                // A header with other fields.
                let header = GzBuilder::new().filename("name").comment("text").extra(vec![7; 20]).mtime(5);
                let mut encoder = header.write(&mut packed, Compression::new((number(state) % 10) as u32));
                encoder.write_all(&data).unwrap();
                encoder.finish().unwrap();
            }
            match number(state) % 8 {
                0 => {
                    let at = number(state) % packed.len();
                    packed[at] ^= 1 << (number(state) % 8);
                }
                1 => packed.truncate(number(state) % packed.len()),
                // The checksum or the length.
                2 => {
                    let at = packed.len() - 1 - number(state) % 8;
                    packed[at] = number(state) as u8;
                }
                // The header.
                3 => {
                    let at = number(state) % 12;
                    packed[at] = number(state) as u8;
                }
                4 => packed.extend((0..number(state) % 20).map(|_| number(state) as u8 & 1)),
                _ => {}
            }
            let mut expected = Vec::new();
            let is_good = MultiGzDecoder::new(&*packed).read_to_end(&mut expected).is_ok();
            let found = gunzip(&packed);
            assert_eq!(found.is_ok(), is_good, "round {round}");
            assert!(found.is_err() || **found.as_ref().unwrap() == expected, "round {round}");
            *(if is_good { &mut good } else { &mut bad }) += 1;
        }
        assert!(good > 1000 && bad > 500, "{good} {bad}");
        assert!(gunzip(b"").is_err());
    }
}

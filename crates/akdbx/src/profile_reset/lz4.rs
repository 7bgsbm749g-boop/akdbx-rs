//! The compressed files of Firefox: a header, the size and one raw LZ4 block.

use crate::leveldb_raw::copy_back;

pub const MAGIC: &[u8] = b"mozLz40\0";

/// A length that continues in more bytes while they are 255.
fn length(data: &[u8], position: &mut usize, start: u8) -> Option<usize> {
    let mut length = usize::from(start);
    if start == 15 {
        loop {
            let byte = *data.get(*position)?;
            *position += 1;
            length += usize::from(byte);
            if byte != 255 {
                break;
            }
        }
    }
    Some(length)
}

/// Decompress one raw LZ4 block. `None` when it is damaged.
pub fn block_decompress(data: &[u8]) -> Option<Vec<u8>> {
    let mut output = Vec::new();
    let mut position = 0;
    while let Some(token) = data.get(position) {
        position += 1;
        let literals = length(data, &mut position, token >> 4)?;
        output.extend_from_slice(data.get(position..position + literals)?);
        position += literals;
        if position == data.len() {
            break;
        }
        let offset = data.get(position..position + 2)?;
        let offset = usize::from(u16::from_le_bytes([offset[0], offset[1]]));
        position += 2;
        let copied = length(data, &mut position, token & 15)?;
        copy_back(&mut output, offset, copied + 4).ok()?;
    }
    Some(output)
}

/// The content of a mozLz4 file. `None` when it is damaged or another kind of file.
pub fn mozlz4_decompress(data: &[u8]) -> Option<Vec<u8>> {
    let (size, block) = data.strip_prefix(MAGIC)?.split_first_chunk()?;
    let output = block_decompress(block)?;
    (output.len() as u64 == u64::from(u32::from_le_bytes(*size))).then_some(output)
}

/// A valid mozLz4 file with one literal-only LZ4 sequence: no compression, and so no risk from the format.
pub fn mozlz4_compress(data: &[u8]) -> Vec<u8> {
    let mut output = MAGIC.to_vec();
    output.extend_from_slice(&(data.len() as u32).to_le_bytes());
    output.push((data.len().min(15) as u8) << 4);
    if let Some(rest) = data.len().checked_sub(15) {
        output.extend(std::iter::repeat_n(255, rest / 255));
        output.push((rest % 255) as u8);
    }
    output.extend_from_slice(data);
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_and_files_decompress() {
        assert_eq!(block_decompress(b"\x32abc\x03\x00\x10d").unwrap(), b"abcabcabcd");
        for size in [0, 1, 14, 15, 16, 269, 270, 271, 1000] {
            let data = vec![b'x'; size];
            assert_eq!(mozlz4_decompress(&mozlz4_compress(&data)).unwrap(), data, "{size}");
        }
        for damaged in [&b"\x32ab"[..], b"\x32abc\x04\x00", b"\x32abc\x03", b"\xf0\xff", b"\x02\x00\x00"] {
            assert!(block_decompress(damaged).is_none(), "{damaged:?}");
        }
        assert!(mozlz4_decompress(b"mozLz40\0\x05\0\0\0\x10a").is_none());
        assert!(mozlz4_decompress(b"mozLz40\0\0\0").is_none() && mozlz4_decompress(b"").is_none());
    }
}

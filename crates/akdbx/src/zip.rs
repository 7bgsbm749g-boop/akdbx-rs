//! ZIP archives in memory: written with fixed times, so that the same files always give the same archive, and
//! read strictly enough to compare a signed add-on with what was submitted, or to take the programs out of a
//! release.

use flate2::Compression;
use flate2::Crc;
use flate2::read::{DeflateDecoder, DeflateEncoder};
use std::io::{self, Read};

const LOCAL: &[u8] = b"PK\x03\x04";
const CENTRAL: &[u8] = b"PK\x01\x02";
const END: &[u8] = b"PK\x05\x06";
const LOCATOR_64: &[u8] = b"PK\x06\x07";
const END_SIZE: usize = 22;
const LOCATOR_64_SIZE: usize = 20;
const UTF_8_NAME: u16 = 0x800;
/// Encrypted, patched or strongly encrypted data.
const UNREADABLE_FLAGS: u16 = 0x1 | 0x20 | 0x40;
/// 1 January 2020.
const DATE: u16 = (2020 - 1980) << 9 | 1 << 5 | 1;
/// Version 2.0 of the format, which has folders and compression.
const VERSION: u16 = 20;
const NEWEST_VERSION: u8 = 63;
/// The archive comes from a Unix system, so its file modes count.
const UNIX: u16 = 3;
const STORED: u16 = 0;
const DEFLATED: u16 = 8;

fn checksum(data: &[u8]) -> u32 {
    let mut crc = Crc::new();
    crc.update(data);
    crc.sum()
}

fn put(output: &mut Vec<u8>, shorts: &[u16]) {
    output.extend(shorts.iter().flat_map(|value| value.to_le_bytes()));
}

fn put_long(output: &mut Vec<u8>, longs: &[u32]) {
    output.extend(longs.iter().flat_map(|value| value.to_le_bytes()));
}

fn too_large<E>(_: E) -> io::Error {
    io::Error::other("the archive is too large")
}

/// An archive of compressed files, only readable by their owner.
pub fn compressed<'a>(files: impl IntoIterator<Item = (&'a str, &'a [u8])>) -> io::Result<Vec<u8>> {
    let deflate = |data: &'a [u8]| {
        let mut packed = Vec::new();
        DeflateEncoder::new(data, Compression::default()).read_to_end(&mut packed)?;
        Ok(packed)
    };
    archive(files, DEFLATED, 0o600, deflate)
}

/// An archive of uncompressed files that everyone can read. Its bytes depend only on the files.
pub fn stored<'a>(files: impl IntoIterator<Item = (&'a str, &'a [u8])>) -> io::Result<Vec<u8>> {
    archive(files, STORED, 0o644, Ok)
}

fn archive<'a, D: AsRef<[u8]>>(
    files: impl IntoIterator<Item = (&'a str, &'a [u8])>,
    method: u16,
    mode: u32,
    pack: impl Fn(&'a [u8]) -> io::Result<D>,
) -> io::Result<Vec<u8>> {
    let (mut output, mut directory, mut count) = (Vec::new(), Vec::new(), 0_u16);
    for (name, data) in files {
        let packed = pack(data)?;
        let packed = packed.as_ref();
        let offset = u32::try_from(output.len()).map_err(too_large)?;
        let mut shared = Vec::new();
        put(&mut shared, &[VERSION, if name.is_ascii() { 0 } else { UTF_8_NAME }, method, 0, DATE]);
        let packed_size = u32::try_from(packed.len()).map_err(too_large)?;
        put_long(&mut shared, &[checksum(data), packed_size, u32::try_from(data.len()).map_err(too_large)?]);
        // The length of the name, and no extra field.
        put(&mut shared, &[u16::try_from(name.len()).map_err(too_large)?, 0]);
        output.extend([LOCAL, &shared, name.as_bytes(), packed].concat());
        directory.extend(CENTRAL);
        put(&mut directory, &[UNIX << 8 | VERSION]);
        directory.extend(shared);
        // No comment, the first disk and no internal attributes.
        put(&mut directory, &[0, 0, 0]);
        put_long(&mut directory, &[mode << 16, offset]);
        directory.extend(name.as_bytes());
        count = count.checked_add(1).ok_or_else(|| too_large(()))?;
    }
    let offset = u32::try_from(output.len()).map_err(too_large)?;
    let size = u32::try_from(directory.len()).map_err(too_large)?;
    output.extend(directory);
    output.extend(END);
    put(&mut output, &[0, 0, count, count]);
    put_long(&mut output, &[size, offset]);
    put(&mut output, &[0]);
    Ok(output)
}

/// A file as the directory of an archive names it.
pub struct Entry {
    pub name: String,
    /// The size of the content.
    pub size: u64,
    raw_name: Vec<u8>,
    flags: u16,
    method: u16,
    checksum: u32,
    packed_size: u64,
    /// Where the local header starts. A damaged archive can give a place outside itself.
    offset: i128,
    /// Where the next local header or the directory starts.
    end: i128,
}

pub struct Archive<'a> {
    data: &'a [u8],
    pub entries: Vec<Entry>,
}

/// Fixed-size numbers from the start of a slice.
struct Fields<'a>(&'a [u8]);

impl Fields<'_> {
    fn next<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (value, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(*value)
    }

    fn short(&mut self) -> Option<u16> {
        self.next().map(u16::from_le_bytes)
    }

    fn long(&mut self) -> Option<u32> {
        self.next().map(u32::from_le_bytes)
    }

    fn skip(&mut self, count: usize) -> Option<()> {
        self.0 = self.0.get(count..)?;
        Some(())
    }
}

/// Take up to `count` bytes from the start.
fn take<'a>(data: &mut &'a [u8], count: usize) -> &'a [u8] {
    let (taken, rest) = data.split_at(count.min(data.len()));
    *data = rest;
    taken
}

/// Where the end record starts: at the very end, or before a comment.
fn end_record(data: &[u8]) -> Option<usize> {
    let last = data.len().checked_sub(END_SIZE)?;
    if data[last..].starts_with(END) && data.ends_with(&[0, 0]) {
        return Some(last);
    }
    let earliest = last.saturating_sub(usize::from(u16::MAX));
    let start = earliest + data[earliest..].windows(END.len()).rposition(|window| window == END)?;
    (start <= last).then_some(start)
}

impl Entry {
    fn parse(directory: &mut &[u8]) -> Option<Entry> {
        let mut fields = Fields(directory);
        (fields.next::<4>()? == *CENTRAL).then_some(())?;
        fields.skip(2)?;
        let [version, _] = fields.next()?;
        (version <= NEWEST_VERSION).then_some(())?;
        let (flags, method) = (fields.short()?, fields.short()?);
        fields.skip(4)?;
        let checksum = fields.long()?;
        let (packed_size, size) = (fields.long()?, fields.long()?);
        let lengths = [fields.short()?, fields.short()?, fields.short()?].map(usize::from);
        fields.skip(8)?;
        let offset = fields.long()?;
        let mut rest = fields.0;
        let raw_name = take(&mut rest, lengths[0]);
        let extra = take(&mut rest, lengths[1]);
        take(&mut rest, lengths[2]);
        *directory = rest;
        // A name in an old character set stays unreadable: no wanted name has such characters.
        let name = match std::str::from_utf8(raw_name) {
            Ok(name) if name.is_ascii() || flags & UTF_8_NAME != 0 => name.to_owned(),
            Err(_) if flags & UTF_8_NAME != 0 => return None,
            _ => String::from_utf8_lossy(raw_name).into_owned() + "\u{fffd}",
        };
        let mut entry = Entry {
            name: clean_name(&name),
            size: size.into(),
            raw_name: raw_name.to_owned(),
            flags,
            method,
            checksum,
            packed_size: packed_size.into(),
            offset: offset.into(),
            end: 0,
        };
        entry.read_extra(extra)?;
        Some(entry)
    }

    /// Large sizes, and a name in UTF-8 for one in an old character set.
    fn read_extra(&mut self, mut extra: &[u8]) -> Option<()> {
        while extra.len() >= 4 {
            let mut fields = Fields(extra);
            let (kind, length) = (fields.short()?, usize::from(fields.short()?));
            let data = fields.0.get(..length)?;
            extra = &fields.0[length..];
            let mut fields = Fields(data);
            let mut large = || fields.next().map(u64::from_le_bytes);
            match kind {
                1 => {
                    let limit = u64::from(u32::MAX);
                    if self.size == limit {
                        self.size = large()?;
                    }
                    if self.packed_size == limit {
                        self.packed_size = large()?;
                    }
                    if self.offset == i128::from(limit) {
                        self.offset = large()?.into();
                    }
                }
                0x7075 => {
                    let [version] = fields.next()?;
                    let wanted = fields.long()?;
                    if version == 1 && wanted == checksum(&self.raw_name) {
                        let name = std::str::from_utf8(fields.0).ok()?;
                        if !name.is_empty() {
                            self.name = clean_name(name);
                        }
                    }
                }
                _ => {}
            }
        }
        Some(())
    }
}

fn clean_name(name: &str) -> String {
    let name = name.split('\0').next().unwrap_or_default();
    if cfg!(windows) { name.replace('\\', "/") } else { name.to_owned() }
}

impl<'a> Archive<'a> {
    /// Read the directory. `None` for an archive that is damaged, or too large for the original format.
    pub fn open(data: &'a [u8]) -> Option<Archive<'a>> {
        let end = end_record(data)?;
        let locator = end.checked_sub(LOCATOR_64_SIZE);
        if locator.is_some_and(|start| data[start..].starts_with(LOCATOR_64)) {
            return None;
        }
        let mut fields = Fields(&data[end..]);
        fields.skip(12)?;
        let (size, offset) = (fields.long()? as usize, i128::from(fields.long()?));
        let start = end.checked_sub(size)?;
        // Data before the archive moves every place in it.
        let before = start as i128 - offset;
        let mut directory = &data[start..end];
        let mut entries = Vec::new();
        while !directory.is_empty() {
            let mut entry = Entry::parse(&mut directory)?;
            entry.offset += before;
            entries.push(entry);
        }
        let mut order: Vec<usize> = (0..entries.len()).collect();
        order.sort_by_key(|index| entries[*index].offset);
        let mut end = start as i128;
        for index in order.into_iter().rev() {
            entries[index].end = end;
            end = entries[index].offset;
        }
        Some(Archive { data, entries })
    }

    /// The content of a file. `None` when it is damaged or cannot be read.
    pub fn read(&self, entry: &Entry) -> Option<Vec<u8>> {
        let mut fields = Fields(self.data.get(usize::try_from(entry.offset).ok()?..)?);
        (fields.next::<4>()? == *LOCAL).then_some(())?;
        fields.skip(2)?;
        let flags = fields.short()?;
        fields.skip(18)?;
        let (name, extra) = (usize::from(fields.short()?), usize::from(fields.short()?));
        let same_name = fields.0.get(..name)? == entry.raw_name
            && (entry.raw_name.is_ascii() || (flags ^ entry.flags) & UTF_8_NAME == 0);
        if !same_name || entry.flags & UNREADABLE_FLAGS != 0 {
            return None;
        }
        fields.skip(name + extra)?;
        let start = (self.data.len() - fields.0.len()) as i128;
        // Files that share their data can unpack to far more than the archive holds.
        if start + i128::from(entry.packed_size) > entry.end && entry.end != entry.offset {
            return None;
        }
        let packed = fields.0.get(..usize::try_from(entry.packed_size).ok()?)?;
        let mut content = Vec::new();
        match entry.method {
            STORED => content.extend(packed.iter().take(usize::try_from(entry.size).ok()?)),
            DEFLATED => match DeflateDecoder::new(packed).take(entry.size).read_to_end(&mut content) {
                Err(error) if error.kind() != io::ErrorKind::UnexpectedEof => return None,
                _ => {}
            },
            _ => return None,
        }
        (checksum(&content) == entry.checksum).then_some(content)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archives_read_back() {
        let large = "text ".repeat(5000);
        let files: [(&str, &[u8]); 3] =
            [("a.txt", b"one"), ("folder/\u{e9}.js", large.as_bytes()), ("empty", b"")];
        let data = compressed(files).unwrap();
        assert!(data.len() < 1000);
        let plain = stored(files).unwrap();
        assert!(plain.windows(large.len()).any(|part| part == large.as_bytes()));
        for before in [&b""[..], b"data before the archive"] {
            for data in [&data, &plain] {
                let moved = [before, data].concat();
                let archive = Archive::open(&moved).unwrap();
                let found: Vec<_> =
                    archive.entries.iter().map(|entry| (entry.name.as_str(), archive.read(entry))).collect();
                assert_eq!(found, files.map(|(name, data)| (name, Some(data.to_vec()))));
            }
        }
        assert!(Archive::open(&compressed([]).unwrap()).unwrap().entries.is_empty());
    }

    #[test]
    fn damaged_archives_are_refused_without_a_panic() {
        let data = compressed([("a", &b"some content"[..]), ("b", b"more")]).unwrap();
        for length in 0..data.len() {
            assert!(Archive::open(&data[..length]).is_none(), "{length}");
        }
        for place in 0..data.len() {
            for value in [0, 1, 0x7f, 0xff] {
                let mut data = data.clone();
                data[place] = value;
                if let Some(archive) = Archive::open(&data) {
                    for entry in &archive.entries {
                        archive.read(entry);
                    }
                }
            }
        }
    }
}

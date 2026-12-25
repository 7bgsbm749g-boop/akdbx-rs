//! A small LevelDB reader and writer for the stores of Chromium browsers.
//!
//! `profile_reset` uses it to prove that a store holds no trace of a site, record by record (live and deleted,
//! in every file), and to rebuild a store without the removed keys. Rebuilding into a new folder is the only way
//! to be sure: a compacted store still keeps compaction pointers and file bounds in its MANIFEST, and old files
//! can keep deleted values until a later compaction.
//!
//! Formats (<https://github.com/google/leveldb/tree/main/doc>):
//!   * `.log` and MANIFEST files: 32 KiB blocks of records with a 7-byte header (masked CRC32C, length, type
//!     FULL/FIRST/MIDDLE/LAST). A `.log` record is a write batch: 8-byte sequence, 4-byte count, then entries
//!     (type 1 = value, 0 = deletion) with varint-prefixed key and value.
//!   * `.ldb`/`.sst` tables: 48-byte footer (metaindex and index handles, magic), an index block that names the
//!     data blocks, prefix-compressed block entries with a restart array, and a 5-byte block trailer
//!     (compression, CRC). Internal keys end with 8 bytes: sequence << 8 | type.
//!
//! Only uncompressed and Snappy blocks are read. Any other compression is an error, so a store that cannot be
//! read is never reported as clean.

use crate::text;
use indexmap::IndexMap;
use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

const BLOCK_SIZE: usize = 32768;
const HEADER_SIZE: usize = 7;
const FULL: u8 = 1;
const FIRST: u8 = 2;
const MIDDLE: u8 = 3;
const LAST: u8 = 4;
pub const TYPE_DELETION: u8 = 0;
pub const TYPE_VALUE: u8 = 1;
const TABLE_MAGIC: u64 = 0xdb47_7524_8b80_fb57;
const FOOTER_SIZE: usize = 48;
/// The order that a store has unless its application names another one.
pub const BYTEWISE: &str = "leveldb.BytewiseComparator";
/// The usual size of one write batch.
pub const BATCH_BYTES: usize = 1 << 20;

#[derive(Debug)]
pub enum LevelDbError {
    /// The folder is not a LevelDB store that this module can read or write.
    Refused(String),
    /// A number runs past the end of a table block. The store is damaged.
    CutShort,
    Io(io::Error),
}

impl fmt::Display for LevelDbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LevelDbError::Refused(message) => f.write_str(message),
            LevelDbError::CutShort => f.write_str("table cut short"),
            LevelDbError::Io(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for LevelDbError {}

impl From<io::Error> for LevelDbError {
    fn from(error: io::Error) -> Self {
        LevelDbError::Io(error)
    }
}

type Result<T> = std::result::Result<T, LevelDbError>;

fn refuse<T>(message: impl Into<String>) -> Result<T> {
    Err(LevelDbError::Refused(message.into()))
}

/// One record of a data file: a value, or the marker of a deletion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub user_key: Vec<u8>,
    pub value: Vec<u8>,
    /// The sequence number. A damaged batch can count past 64 bits.
    pub seq: u128,
    pub live: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Manifest {
    pub comparator: Option<String>,
    pub log_number: u128,
    pub prev_log_number: u128,
    pub next_file: u128,
    pub last_sequence: u128,
    /// The numbers of the table files of the current version.
    pub files: BTreeSet<u128>,
}

const fn crc_table() -> [u32; 256] {
    let mut table = [0; 256];
    let mut n = 0;
    while n < 256 {
        let mut crc = n as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 == 1 { (crc >> 1) ^ 0x82F6_3B78 } else { crc >> 1 };
            bit += 1;
        }
        table[n] = crc;
        n += 1;
    }
    table
}

static CRC_TABLE: [u32; 256] = crc_table();

/// CRC32C (Castagnoli) of `data`, as the continuation of `crc`; begin with 0.
pub fn crc32c(data: &[u8], crc: u32) -> u32 {
    !data.iter().fold(!crc, |crc, byte| CRC_TABLE[(crc as u8 ^ byte) as usize] ^ (crc >> 8))
}

/// LevelDB stores CRCs masked, so that a CRC of data that holds CRCs stays well spread.
fn masked(crc: u32) -> u32 {
    crc.rotate_right(15).wrapping_add(0xA282_EAD8)
}

/// The bytes from `start`, at most `length` of them. A cut value ends with the data.
fn slice(data: &[u8], start: usize, length: u128) -> &[u8] {
    let start = start.min(data.len());
    &data[start..advance(start, length).min(data.len())]
}

fn advance(position: usize, length: u128) -> usize {
    usize::try_from(length).map_or(usize::MAX, |length| position.saturating_add(length))
}

/// Read a number and move `position` past it.
fn varint(data: &[u8], position: &mut usize) -> Result<u128> {
    let mut result = 0;
    let mut shift = 0;
    loop {
        let byte = *data.get(*position).ok_or(LevelDbError::CutShort)?;
        *position += 1;
        result |= u128::from(byte & 0x7F) << shift;
        if byte < 0x80 {
            return Ok(result);
        }
        shift += 7;
        if shift > 63 {
            return refuse("varint too long");
        }
    }
}

pub fn put_varint(mut value: u64, output: &mut Vec<u8>) {
    while value >= 0x80 {
        output.push(value as u8 | 0x80);
        value >>= 7;
    }
    output.push(value as u8);
}

/// Append `length` bytes copied from `offset` bytes back. An overlap repeats the pattern.
pub(crate) fn copy_back(output: &mut Vec<u8>, offset: usize, length: usize) -> Result<()> {
    if offset == 0 || offset > output.len() {
        return refuse("compressed copy points outside the output");
    }
    let start = output.len() - offset;
    let mut left = length;
    while left > 0 {
        let size = left.min(output.len() - start);
        output.extend_from_within(start..start + size);
        left -= size;
    }
    Ok(())
}

/// Up to four bytes as a little-endian number; bytes past the end count as absent.
fn little_endian(data: &[u8], start: usize, size: usize) -> usize {
    slice(data, start, size as u128).iter().rev().fold(0, |value, byte| value << 8 | usize::from(*byte))
}

/// Decompress a raw Snappy block (not the framed stream format).
pub fn snappy_decompress(data: &[u8]) -> Result<Vec<u8>> {
    let cut = |_| LevelDbError::Refused("snappy block cut short".into());
    let mut position = 0;
    let size = match varint(data, &mut position) {
        Err(LevelDbError::CutShort) => return Err(cut(())),
        result => result?,
    };
    let mut output = Vec::new();
    while let Some(tag) = data.get(position) {
        position += 1;
        let tag = usize::from(*tag);
        let (length, offset) = match tag & 3 {
            0 => {
                let mut length = tag >> 2;
                if length >= 60 {
                    let extra = length - 59;
                    length = little_endian(data, position, extra);
                    position += extra;
                }
                let Some(literal) = position
                    .checked_add(length + 1)
                    .filter(|end| *end <= data.len())
                    .map(|end| &data[position..end])
                else {
                    return refuse("snappy literal runs past the end");
                };
                output.extend_from_slice(literal);
                position += literal.len();
                continue;
            }
            1 => {
                let low = *data.get(position).ok_or(()).map_err(cut)?;
                position += 1;
                ((tag >> 2 & 7) + 4, (tag >> 5) << 8 | usize::from(low))
            }
            kind => {
                let bytes = if kind == 2 { 2 } else { 4 };
                let offset = little_endian(data, position, bytes);
                position += bytes;
                ((tag >> 2) + 1, offset)
            }
        };
        copy_back(&mut output, offset, length)?;
    }
    if output.len() as u128 != size {
        return refuse("snappy block has the wrong length");
    }
    Ok(output)
}

fn u32_at(data: &[u8], position: usize) -> u32 {
    little_endian(data, position, 4) as u32
}

fn u64_at(data: &[u8], position: usize) -> u64 {
    u64::from(u32_at(data, position)) | u64::from(u32_at(data, position + 4)) << 32
}

/// The records of a log-format file. Damage skips the rest of its block, as in LevelDB.
fn log_payloads(data: &[u8]) -> Vec<Vec<u8>> {
    let mut payloads = Vec::new();
    let mut parts: Option<Vec<u8>> = None;
    let mut position = 0;
    while position + HEADER_SIZE <= data.len() {
        let room = BLOCK_SIZE - position % BLOCK_SIZE;
        if room < HEADER_SIZE {
            position += room;
            continue;
        }
        let length = little_endian(data, position + 4, 2);
        let kind = data[position + 6];
        let start = position + HEADER_SIZE;
        if length > room - HEADER_SIZE || start + length > data.len() || !(FULL..=LAST).contains(&kind) {
            // Zero padding, a damaged header or an unfinished write.
            position += room;
            parts = None;
            continue;
        }
        let chunk = &data[start..start + length];
        position = start + length;
        match kind {
            FULL => {
                parts = None;
                payloads.push(chunk.to_vec());
            }
            FIRST => parts = Some(chunk.to_vec()),
            _ => {
                if let Some(joined) = &mut parts {
                    joined.extend_from_slice(chunk);
                }
                if kind == LAST {
                    payloads.extend(parts.take());
                }
            }
        }
    }
    payloads
}

/// The entries of one write batch. A batch that is cut short keeps the entries before the cut.
fn batch_records(batch: &[u8], visit: &mut dyn FnMut(Record)) -> Result<()> {
    if batch.len() < 12 {
        return Ok(());
    }
    let (seq, count) = (u64_at(batch, 0), u32_at(batch, 8));
    let mut position = 12;
    for index in 0..count {
        let read = |position: &mut usize| -> Result<Option<Record>> {
            let kind = *batch.get(*position).ok_or(LevelDbError::CutShort)?;
            if kind != TYPE_DELETION && kind != TYPE_VALUE {
                return Ok(None);
            }
            *position += 1;
            let mut text = || -> Result<Vec<u8>> {
                let length = varint(batch, position)?;
                let text = slice(batch, *position, length).to_vec();
                *position = advance(*position, length);
                Ok(text)
            };
            let user_key = text()?;
            let value = if kind == TYPE_VALUE { text()? } else { Vec::new() };
            let seq = u128::from(seq) + u128::from(index);
            Ok((*position <= batch.len()).then_some(Record {
                user_key,
                value,
                seq,
                live: kind == TYPE_VALUE,
            }))
        };
        match read(&mut position) {
            Ok(Some(record)) => visit(record),
            Ok(None) | Err(LevelDbError::CutShort) => break,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn read_block(data: &[u8], offset: u128, size: u128) -> Result<Vec<u8>> {
    if offset + size + 5 > data.len() as u128 {
        return refuse("table block runs past the end of the file");
    }
    let (offset, size) = (offset as usize, size as usize);
    let raw = &data[offset..offset + size];
    match data[offset + size] {
        0 => Ok(raw.to_vec()),
        1 => snappy_decompress(raw),
        other => refuse(format!("unsupported table block compression type {other}")),
    }
}

/// What to do with each key and value of a block.
type VisitEntry<'a> = &'a mut dyn FnMut(&[u8], &[u8]) -> Result<()>;

fn block_entries(block: &[u8], visit: VisitEntry<'_>) -> Result<()> {
    if block.len() < 4 {
        return refuse("table block too short");
    }
    let restarts = u64::from(u32_at(block, block.len() - 4));
    let Some(limit) = (block.len() as u64).checked_sub(4 * (restarts + 1)) else {
        return refuse("table block restart array is damaged");
    };
    let mut position = 0;
    let mut key = Vec::new();
    while (position as u64) < limit {
        let shared = varint(block, &mut position)?;
        let unshared = varint(block, &mut position)?;
        let size = varint(block, &mut position)?;
        if shared > key.len() as u128 {
            return refuse("table block entry shares more than the previous key");
        }
        key.truncate(shared as usize);
        key.extend_from_slice(slice(block, position, unshared));
        position = advance(position, unshared);
        visit(&key, slice(block, position, size))?;
        position = advance(position, size);
    }
    Ok(())
}

fn table_records(data: &[u8], file: &str, visit: &mut dyn FnMut(Record)) -> Result<()> {
    if data.len() < FOOTER_SIZE || u64_at(data, data.len() - 8) != TABLE_MAGIC {
        return refuse(format!("{file} is not a LevelDB table"));
    }
    let footer = &data[data.len() - FOOTER_SIZE..];
    let mut position = 0;
    // The metaindex names filters only.
    varint(footer, &mut position)?;
    varint(footer, &mut position)?;
    let offset = varint(footer, &mut position)?;
    let size = varint(footer, &mut position)?;
    block_entries(&read_block(data, offset, size)?, &mut |_separator, handle| {
        let mut position = 0;
        let offset = varint(handle, &mut position)?;
        let size = varint(handle, &mut position)?;
        block_entries(&read_block(data, offset, size)?, &mut |internal_key, value| {
            let Some((user_key, tag)) = internal_key.split_last_chunk() else {
                return refuse(format!("{file} has an internal key without its trailer"));
            };
            let tag = u64::from_le_bytes(*tag);
            visit(Record {
                user_key: user_key.to_vec(),
                value: value.to_vec(),
                seq: u128::from(tag >> 8),
                live: tag as u8 == TYPE_VALUE,
            });
            Ok(())
        })
    })
}

/// The number and the ending of the name of a data file.
fn data_file(name: &str) -> Option<(u128, &str)> {
    let (number, ending) = name.split_once('.')?;
    let digits = !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit());
    if !digits || !matches!(ending, "log" | "ldb" | "sst") {
        return None;
    }
    Some((number.parse().unwrap_or(u128::MAX), ending))
}

pub fn is_data_file(name: &str) -> bool {
    data_file(name).is_some()
}

fn name_of(path: &Path) -> String {
    path.file_name().unwrap_or_default().to_string_lossy().into_owned()
}

/// The `.log`, `.ldb` and `.sst` files of a store with their numbers, the oldest file number first.
fn numbered_files(folder: &Path) -> Result<Vec<(u128, PathBuf)>> {
    let mut found = Vec::new();
    for item in fs::read_dir(folder)? {
        let path = item?.path();
        if let Some((number, _)) = data_file(&name_of(&path))
            && path.is_file()
        {
            found.push((number, path));
        }
    }
    found.sort();
    Ok(found)
}

/// The `.log`, `.ldb` and `.sst` files of a store, the oldest file number first.
pub fn data_files(folder: &Path) -> Result<Vec<PathBuf>> {
    Ok(numbered_files(folder)?.into_iter().map(|(_, path)| path).collect())
}

/// Every record of one data file, live and deleted.
pub fn visit_file(path: &Path, visit: &mut dyn FnMut(Record)) -> Result<()> {
    let data = fs::read(path)?;
    if path.extension().is_some_and(|ending| ending == "log") {
        log_payloads(&data).iter().try_for_each(|batch| batch_records(batch, visit))
    } else {
        table_records(&data, &name_of(path), visit)
    }
}

/// Every record in every data file of the folder, live and deleted, also files that the store no longer uses.
pub fn visit_records(folder: &Path, visit: &mut dyn FnMut(Record)) -> Result<()> {
    data_files(folder)?.iter().try_for_each(|path| visit_file(path, visit))
}

fn read_current(folder: &Path) -> Option<(String, Vec<u8>)> {
    let name = fs::read(folder.join("CURRENT")).ok()?;
    let name = String::from_utf8(name).ok().filter(|name| name.is_ascii())?;
    let name = text::strip(&name).to_owned();
    let data = fs::read(folder.join(&name)).ok()?;
    Some((name, data))
}

/// Add one edit of the MANIFEST: the removed tables go before the new ones come.
fn apply_edit(edit: &[u8], manifest: &mut Manifest, files: &mut BTreeSet<(u128, u128)>) -> Result<()> {
    let (mut removed, mut added) = (Vec::new(), Vec::new());
    let mut position = 0;
    while position < edit.len() {
        let mut number = || varint(edit, &mut position);
        match number()? {
            1 => {
                let length = number()?;
                let name = slice(edit, position, length);
                manifest.comparator = Some(String::from_utf8_lossy(name).into_owned());
                position = advance(position, length);
            }
            2 => manifest.log_number = number()?,
            3 => manifest.next_file = number()?,
            4 => manifest.last_sequence = number()?,
            9 => manifest.prev_log_number = number()?,
            // A compaction pointer: level and internal key.
            5 => {
                number()?;
                let length = number()?;
                position = advance(position, length);
            }
            6 => removed.push((number()?, number()?)),
            // A new table: level, number, size, smallest and largest key.
            7 => {
                added.push((number()?, number()?));
                number()?;
                for _ in 0..2 {
                    let length = varint(edit, &mut position)?;
                    position = advance(position, length);
                }
            }
            tag => return refuse(format!("unknown MANIFEST tag {tag}")),
        }
    }
    files.retain(|file| !removed.contains(file));
    files.extend(added);
    Ok(())
}

/// Replay the current MANIFEST: comparator, log numbers and the table files of the current version.
pub fn read_manifest(folder: &Path) -> Result<Manifest> {
    let Some((name, data)) = read_current(folder) else {
        return refuse(format!("{} has no readable CURRENT and MANIFEST", name_of(folder)));
    };
    if !name.starts_with("MANIFEST-") || name.contains(['/', '\\']) {
        return refuse("CURRENT does not name a MANIFEST");
    }
    let (mut manifest, mut files) = (Manifest::default(), BTreeSet::new());
    for edit in log_payloads(&data) {
        match apply_edit(&edit, &mut manifest, &mut files) {
            Err(LevelDbError::CutShort) => return refuse("MANIFEST edit cut short"),
            result => result?,
        }
    }
    manifest.files = files.into_iter().map(|(_, number)| number).collect();
    Ok(manifest)
}

/// The store's current key to value map, as LevelDB itself would read it, in the order of the first record of
/// each key.
///
/// Only the files of the current version count (tables that the MANIFEST lists, logs at or after its log
/// number): an obsolete file can hold records that a later compaction dropped together with their deletion
/// markers.
pub fn live_items(folder: &Path) -> Result<IndexMap<Vec<u8>, Vec<u8>>> {
    let manifest = read_manifest(folder)?;
    let mut latest: IndexMap<Vec<u8>, (u128, bool, Vec<u8>)> = IndexMap::new();
    for (number, path) in numbered_files(folder)? {
        let current = if path.extension().is_some_and(|ending| ending == "log") {
            number >= manifest.log_number || number == manifest.prev_log_number
        } else {
            manifest.files.contains(&number)
        };
        if !current {
            continue;
        }
        visit_file(&path, &mut |record| {
            let item = (record.seq, record.live, record.value);
            match latest.get_mut(&record.user_key) {
                Some(found) if record.seq >= found.0 => *found = item,
                Some(_) => {}
                None => drop(latest.insert(record.user_key, item)),
            }
        })?;
    }
    Ok(latest.into_iter().filter(|(_, item)| item.1).map(|(key, item)| (key, item.2)).collect())
}

/// Frame payloads as log-format records: FULL, or FIRST, MIDDLE and LAST across 32 KiB blocks.
pub fn log_file<'a>(payloads: impl IntoIterator<Item = &'a [u8]>) -> Vec<u8> {
    let mut output = Vec::new();
    for payload in payloads {
        let (mut rest, mut first) = (payload, true);
        loop {
            let room = BLOCK_SIZE - output.len() % BLOCK_SIZE;
            if room < HEADER_SIZE {
                output.resize(output.len() + room, 0);
                continue;
            }
            let (fragment, after) = rest.split_at(rest.len().min(room - HEADER_SIZE));
            rest = after;
            let kind = match (first, rest.is_empty()) {
                (true, true) => FULL,
                (true, false) => FIRST,
                (false, true) => LAST,
                (false, false) => MIDDLE,
            };
            let crc = masked(crc32c(fragment, crc32c(&[kind], 0)));
            output.extend_from_slice(&crc.to_le_bytes());
            output.extend_from_slice(&(fragment.len() as u16).to_le_bytes());
            output.push(kind);
            output.extend_from_slice(fragment);
            first = false;
            if rest.is_empty() {
                break;
            }
        }
    }
    output
}

fn put_bytes(data: &[u8], output: &mut Vec<u8>) {
    put_varint(data.len() as u64, output);
    output.extend_from_slice(data);
}

/// The items as write batches of about `batch_bytes` each, and their number.
fn batches<'a>(
    items: impl IntoIterator<Item = (&'a [u8], &'a [u8])>,
    batch_bytes: usize,
) -> (Vec<Vec<u8>>, u64) {
    let mut result = Vec::new();
    let (mut seq, mut count, mut entries) = (1u64, 0u32, Vec::new());
    let mut finish = |seq: &mut u64, count: &mut u32, entries: &mut Vec<u8>| {
        let mut batch = seq.to_le_bytes().to_vec();
        batch.extend_from_slice(&count.to_le_bytes());
        batch.append(entries);
        result.push(batch);
        *seq += u64::from(*count);
        *count = 0;
    };
    for (key, value) in items {
        let mut entry = vec![TYPE_VALUE];
        put_bytes(key, &mut entry);
        put_bytes(value, &mut entry);
        if count > 0 && entries.len() + entry.len() > batch_bytes {
            finish(&mut seq, &mut count, &mut entries);
        }
        entries.append(&mut entry);
        count += 1;
    }
    if count > 0 {
        finish(&mut seq, &mut count, &mut entries);
    }
    (result, seq - 1)
}

fn write_synced(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut file = File::create(path)?;
    file.write_all(data)?;
    file.sync_all()
}

/// Create a new store in an empty (or missing) folder that holds `items`. Return the number of entries.
///
/// The store is a MANIFEST that points at one write-ahead log (000003.log) with the items as write batches of
/// about `batch_bytes` each. LevelDB replays the log into tables when it next opens the store. It creates LOCK
/// and LOG itself, so none are written. The comparator name must be the one that the application opens the store
/// with (order does not matter inside a log).
pub fn write_fresh<'a>(
    folder: &Path,
    items: impl IntoIterator<Item = (&'a [u8], &'a [u8])>,
    comparator: &str,
    batch_bytes: usize,
) -> Result<u64> {
    fs::create_dir_all(folder)?;
    if fs::read_dir(folder)?.next().is_some() {
        return refuse(format!("{} is not empty", folder.display()));
    }
    let (batches, count) = batches(items, batch_bytes);
    write_synced(&folder.join("000003.log"), &log_file(batches.iter().map(Vec::as_slice)))?;
    let mut edit = Vec::new();
    put_varint(1, &mut edit);
    put_bytes(comparator.as_bytes(), &mut edit);
    // Log number, previous log number, next file number and last sequence.
    for (tag, value) in [(2, 3), (9, 0), (3, 4), (4, count)] {
        put_varint(tag, &mut edit);
        put_varint(value, &mut edit);
    }
    write_synced(&folder.join("MANIFEST-000001"), &log_file([edit.as_slice()]))?;
    write_synced(&folder.join("CURRENT"), b"MANIFEST-000001\n")?;
    #[cfg(unix)]
    File::open(folder)?.sync_all()?;
    Ok(count)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::random;
    use crate::testing::private_folder;

    #[cfg(unix)]
    pub(crate) fn store(folder: &Path, items: &[(&[u8], &[u8])], comparator: &str) {
        write_fresh(folder, items.iter().copied(), comparator, BATCH_BYTES).unwrap();
    }

    /// A `.log` file with one write batch of (type, key, value) entries.
    pub(crate) fn log_with(entries: &[(u8, &[u8], &[u8])], seq: u64) -> Vec<u8> {
        let mut batch = seq.to_le_bytes().to_vec();
        batch.extend((entries.len() as u32).to_le_bytes());
        for (kind, key, value) in entries {
            batch.push(*kind);
            put_bytes(key, &mut batch);
            if *kind == TYPE_VALUE {
                put_bytes(value, &mut batch);
            }
        }
        log_file([batch.as_slice()])
    }

    fn records(folder: &Path) -> Vec<Record> {
        let mut found = Vec::new();
        visit_records(folder, &mut |record| found.push(record)).unwrap();
        found
    }

    fn snappy_literals(data: &[u8]) -> Vec<u8> {
        let mut output = Vec::new();
        put_varint(data.len() as u64, &mut output);
        for chunk in data.chunks(60) {
            output.push((chunk.len() as u8 - 1) << 2);
            output.extend_from_slice(chunk);
        }
        output
    }

    /// A table block without prefix sharing and with one restart point.
    fn block(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
        let mut output = Vec::new();
        for (key, value) in entries {
            put_varint(0, &mut output);
            put_varint(key.len() as u64, &mut output);
            put_varint(value.len() as u64, &mut output);
            output.extend_from_slice(key);
            output.extend_from_slice(value);
        }
        output.extend_from_slice(&[0, 0, 0, 0, 1, 0, 0, 0]);
        output
    }

    /// A small `.ldb`: one data block, an empty metaindex, an index block and the footer.
    fn table_file(records: &[(&[u8], u64, u8, &[u8])], snappy: bool) -> Vec<u8> {
        let internal: Vec<_> = records
            .iter()
            .map(|(key, seq, kind, value)| {
                ([key, &(seq << 8 | u64::from(*kind)).to_le_bytes()[..]].concat(), value.to_vec())
            })
            .collect();
        let mut output = Vec::new();
        let mut put = |raw: Vec<u8>, compress: bool| {
            let payload = if compress { snappy_literals(&raw) } else { raw };
            let mut handle = Vec::new();
            put_varint(output.len() as u64, &mut handle);
            put_varint(payload.len() as u64, &mut handle);
            output.extend_from_slice(&payload);
            output.extend_from_slice(&[u8::from(compress), 0, 0, 0, 0]);
            handle
        };
        let data = put(block(&internal), snappy);
        let mut footer = put(block(&[]), false);
        footer.extend(put(block(&[(internal.last().unwrap().0.clone(), data)]), false));
        footer.resize(40, 0);
        output.extend(footer);
        output.extend(TABLE_MAGIC.to_le_bytes());
        output
    }

    fn manifest_with_table(number: u64, log_number: u64, last_seq: u64) -> Vec<u8> {
        let mut edit = Vec::new();
        put_varint(1, &mut edit);
        put_bytes(BYTEWISE.as_bytes(), &mut edit);
        for value in [2, log_number, 3, log_number + 1, 4, last_seq, 7, 0, number, 100] {
            put_varint(value, &mut edit);
        }
        put_bytes(b"a", &mut edit);
        put_bytes(b"z", &mut edit);
        log_file([edit.as_slice()])
    }

    #[test]
    fn checksums_and_snappy_blocks_follow_their_formats() {
        assert_eq!(crc32c(b"123456789", 0), 0xE306_9283);
        assert_eq!(crc32c(b"6789", crc32c(b"12345", 0)), 0xE306_9283);
        // Literal "abc", a copy of 6 bytes from 3 back, literal "d".
        assert_eq!(snappy_decompress(b"\x0a\x08abc\x09\x03\x00d").unwrap(), b"abcabcabcd");
        // An overlapping copy repeats the pattern.
        assert_eq!(snappy_decompress(b"\x08\x04xy\x16\x02\x00").unwrap(), b"xyxyxyxy");
        let long: Vec<u8> = (0..100).collect();
        assert_eq!(snappy_decompress(&[b"\x64\xf0\x63", &long[..]].concat()).unwrap(), long);
        for damaged in [&b"\x05\x08abc"[..], b"", b"\x04\x08abc\x09", b"\x03\x0cabc", b"\x04\x02\x01\x00"] {
            assert!(matches!(snappy_decompress(damaged), Err(LevelDbError::Refused(_))), "{damaged:?}");
        }
    }

    #[test]
    fn a_fresh_store_reads_back_with_values_across_log_blocks() {
        let (_keep, base) = private_folder();
        let folder = base.join("db");
        let mut items: IndexMap<Vec<u8>, Vec<u8>> =
            (0..120).map(|i| (format!("k{i:04}").into_bytes(), random::vec(i * 523 % 90_000))).collect();
        items.insert(Vec::new(), b"empty key".to_vec());
        let pairs = || items.iter().map(|(key, value)| (key.as_slice(), value.as_slice()));
        assert_eq!(write_fresh(&folder, pairs(), BYTEWISE, 200_000).unwrap(), 121);
        let mut names: Vec<_> =
            fs::read_dir(&folder).unwrap().map(|item| item.unwrap().file_name()).collect();
        names.sort();
        assert_eq!(names, ["000003.log", "CURRENT", "MANIFEST-000001"]);
        assert_eq!(read_manifest(&folder).unwrap().comparator.as_deref(), Some(BYTEWISE));
        assert_eq!(live_items(&folder).unwrap(), items);
        let records = records(&folder);
        assert!(records.iter().all(|record| record.live));
        assert!(records.iter().map(|record| record.seq).eq(1..=121));
        assert!(matches!(write_fresh(&folder, [], BYTEWISE, 1), Err(LevelDbError::Refused(_))));
    }

    #[test]
    fn a_table_file_and_its_log_give_the_live_items() {
        let (_keep, base) = private_folder();
        for snappy in [false, true] {
            let db = base.join(format!("db{snappy}"));
            fs::create_dir(&db).unwrap();
            let table: &[(&[u8], u64, u8, &[u8])] = &[
                (b"gone", 4, TYPE_DELETION, b""),
                (b"gone", 3, TYPE_VALUE, b"old value"),
                (b"keep", 2, TYPE_VALUE, b"kept"),
                (b"over", 1, TYPE_VALUE, b"before"),
            ];
            fs::write(db.join("000005.ldb"), table_file(table, snappy)).unwrap();
            fs::write(db.join("000006.log"), log_with(&[(TYPE_VALUE, b"over", b"after")], 10)).unwrap();
            fs::write(db.join("000002.log"), log_with(&[(TYPE_VALUE, b"stale", b"obsolete")], 20)).unwrap();
            fs::write(db.join("MANIFEST-000007"), manifest_with_table(5, 6, 10)).unwrap();
            fs::write(db.join("CURRENT"), "MANIFEST-000007\n").unwrap();
            let mut found = Vec::new();
            visit_file(&db.join("000005.ldb"), &mut |record| found.push(record)).unwrap();
            assert!(found.iter().map(|r| (&r.user_key[..], r.seq, r.live)).eq([
                (&b"gone"[..], 4, false),
                (b"gone", 3, true),
                (b"keep", 2, true),
                (b"over", 1, true)
            ]));
            let live = live_items(&db).unwrap();
            assert_eq!(live.len(), 2);
            assert_eq!((&live[&b"keep"[..]][..], &live[&b"over"[..]][..]), (&b"kept"[..], &b"after"[..]));
            // The raw view keeps the obsolete log too.
            assert_eq!(records(&db).len(), 6);
        }
    }

    #[test]
    fn an_unknown_block_compression_is_an_error() {
        let (_keep, base) = private_folder();
        let mut data = table_file(&[(b"k", 1, TYPE_VALUE, b"v")], false);
        let compression = block(&[(b"k\x01\x01\0\0\0\0\0\0".to_vec(), b"v".to_vec())]).len();
        data[compression] = 2;
        let path = base.join("000001.ldb");
        fs::write(&path, data).unwrap();
        let error = visit_file(&path, &mut |_| {}).unwrap_err();
        assert_eq!(error.to_string(), "unsupported table block compression type 2");
    }
}

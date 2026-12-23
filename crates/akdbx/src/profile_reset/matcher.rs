//! Search for the names of sites and vendors in text and in raw bytes.

use super::lz4;
use regex::bytes::{Regex, RegexBuilder};
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

const CHUNK: usize = 8 << 20;

/// How a text is stored: one byte per character, or UTF-16LE.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Width {
    Narrow = 1,
    Wide = 2,
}

/// Case-insensitive search for the patterns in text and in raw bytes (Latin-1 and UTF-16LE).
///
/// A pattern with a dot is a domain and matches only at a domain boundary: `x.com` matches `x.com`, `www.x.com`
/// and `https_x.com_0`, never `netflix.com` or `x.com.example`. Another pattern matches anywhere.
pub struct Matcher {
    patterns: Vec<String>,
    /// Finds where a pattern may start; the boundary check follows.
    narrow: Regex,
    both: Regex,
    overlap: usize,
}

/// The character at a place, or `None` for a place outside the data or a wide character above Latin-1.
fn character(data: &[u8], at: usize, width: Width) -> Option<u8> {
    match width {
        Width::Narrow => data.get(at).copied(),
        Width::Wide => data.get(at..at + 2).filter(|pair| pair[1] == 0).map(|pair| pair[0]),
    }
}

fn is_label(byte: Option<u8>) -> bool {
    byte.is_some_and(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

/// True when a domain at `start..end` is not a part of a longer name.
fn at_boundary(data: &[u8], start: usize, end: usize, width: Width) -> bool {
    let step = width as usize;
    let before = |count: usize| start.checked_sub(count * step).and_then(|at| character(data, at, width));
    // Also a boundary: right after a percent-escape (%2F, %2C), as in Firefox's
    // partitionKey=%28https%2Csite%29.
    let hex = |byte: Option<u8>| byte.is_some_and(|byte| byte.is_ascii_hexdigit());
    let escape = || before(3) == Some(b'%') && hex(before(2)) && hex(before(1));
    if is_label(before(1)) && !escape() {
        return false;
    }
    let after = character(data, end, width);
    let next = character(data, end + step, width);
    !is_label(after) && !(after == Some(b'.') && next.is_some_and(|byte| byte.is_ascii_alphanumeric()))
}

impl Matcher {
    pub fn new(patterns: impl IntoIterator<Item = String>) -> Self {
        let mut patterns: Vec<String> = patterns.into_iter().map(|pattern| pattern.to_lowercase()).collect();
        patterns.sort();
        patterns.dedup();
        let narrow: Vec<String> = patterns.iter().map(|pattern| regex::escape(pattern)).collect();
        let wide = patterns.iter().map(|pattern| {
            pattern.chars().map(|c| regex::escape(&c.to_string()) + r"\x00").collect::<String>()
        });
        let build = |alternatives: &[String]| {
            RegexBuilder::new(&alternatives.join("|"))
                .case_insensitive(true)
                .unicode(false)
                .build()
                .expect("escaped patterns")
        };
        let both: Vec<String> = narrow.iter().cloned().chain(wide).collect();
        let overlap = 4 * patterns.iter().map(String::len).max().unwrap_or(0) + 8;
        Matcher { narrow: build(&narrow), both: build(&both), patterns, overlap }
    }

    pub fn patterns(&self) -> &[String] {
        &self.patterns
    }

    fn matches_at(&self, data: &[u8], start: usize, width: Width) -> bool {
        self.patterns.iter().any(|pattern| {
            let end = start + pattern.len() * width as usize;
            let equal = |(index, wanted): (usize, u8)| {
                character(data, start + index * width as usize, width)
                    .is_some_and(|byte| byte.eq_ignore_ascii_case(&wanted))
            };
            pattern.bytes().enumerate().all(equal)
                && (!pattern.contains('.') || at_boundary(data, start, end, width))
        })
    }

    fn search(&self, regex: &Regex, data: &[u8], widths: &[Width]) -> bool {
        let mut from = 0;
        while let Some(found) = regex.find_at(data, from) {
            if widths.iter().any(|width| self.matches_at(data, found.start(), *width)) {
                return true;
            }
            // Another pattern can begin inside this one.
            from = found.start() + 1;
        }
        false
    }

    pub fn text(&self, text: &str) -> bool {
        // The letters that become an ASCII letter without their case count as that letter. Every other
        // character is outside a name.
        let folded: Vec<u8> = text
            .chars()
            .map(|c| match c {
                '\u{130}' | '\u{131}' => b'i',
                '\u{17f}' => b's',
                '\u{212a}' => b'k',
                c => u8::try_from(c).ok().filter(u8::is_ascii).unwrap_or(0xff),
            })
            .collect();
        self.search(&self.narrow, &folded, &[Width::Narrow])
    }

    pub fn raw(&self, data: &[u8]) -> bool {
        self.search(&self.both, data, &[Width::Narrow, Width::Wide])
    }

    /// Search the bytes of a file in chunks. A mozLz4 file is also searched decompressed; one that cannot be read
    /// cannot be proven clean, so it counts as a match.
    pub fn file(&self, path: &Path) -> io::Result<bool> {
        let mut file = File::open(path)?;
        let mut window = Vec::new();
        (&mut file).take(lz4::MAGIC.len() as u64).read_to_end(&mut window)?;
        if window == lz4::MAGIC {
            file.read_to_end(&mut window)?;
            return Ok(
                self.raw(&window) || lz4::mozlz4_decompress(&window).is_none_or(|data| self.raw(&data))
            );
        }
        loop {
            let size = (&mut file).take(CHUNK as u64).read_to_end(&mut window)?;
            if self.raw(&window) {
                return Ok(true);
            }
            if size == 0 {
                return Ok(false);
            }
            // Keep the end of this chunk, because a name can cross into the next one.
            let keep = self.overlap.min(size);
            window.drain(..window.len() - keep);
        }
    }

    /// As [`Matcher::file`], but a file that cannot be read does not match.
    pub fn readable_file(&self, path: &Path) -> bool {
        self.file(path).unwrap_or(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn a_site_matches_only_at_a_domain_boundary() {
        let matcher = Matcher::new(["x.com".into(), "box.com".into()]);
        for text in [
            "x.com",
            "www.x.com",
            ".x.com",
            "https_x.com_0.indexeddb.leveldb",
            "https+++www.x.com",
            "https://BOX.com/login",
            "_https://box.com\0\u{1}k",
            "x.com.",
            "a%2Fx.com",
            "netflix.com x.com",
        ] {
            assert!(matcher.text(text) && matcher.raw(text.as_bytes()) && matcher.raw(&wide(text)), "{text}");
        }
        for text in [
            "netflix.com",
            "dropbox.com",
            "https_www.dropbox.com_0.indexeddb.leveldb",
            "xbox.com",
            "my-box.com",
            "x.com.example.org",
            "https://fedex.com/",
            "x.com-1",
            "2Fx.com",
            "x.co",
            "",
        ] {
            assert!(
                !matcher.text(text) && !matcher.raw(text.as_bytes()) && !matcher.raw(&wide(text)),
                "{text}"
            );
        }
    }

    #[test]
    fn a_vendor_marker_matches_anywhere() {
        let matcher = Matcher::new(["datadome".into()]);
        assert!(matcher.text("ddSession_DataDome2") && matcher.raw(&wide("xdatadomex")));
        // Without their case, these letters are the ASCII ones.
        let matcher = Matcher::new(["kpsdk".into(), "site.io".into()]);
        assert!(matcher.text("\u{212a}p\u{17f}dk") && matcher.text("S\u{130}TE.\u{131}o"));
    }

    #[test]
    fn a_site_after_a_percent_escape_matches() {
        let matcher = Matcher::new(["npmjs.com".into()]);
        assert!(matcher.text("https+++www.recaptcha.net^partitionKey=%28https%2Cnpmjs.com%29"));
        assert!(matcher.text("https%3A%2F%2Fnpmjs.com%2Flogin"));
        assert!(!matcher.text("https%3A%2F%2Fmynpmjs.com%2Flogin"));
    }

    #[test]
    fn a_name_across_two_chunks_is_found() {
        let (_keep, base) = crate::testing::private_folder();
        let path = base.join("large");
        let matcher = Matcher::new(["example.com".into()]);
        let mut data = vec![b' '; CHUNK + 100];
        assert!(!{
            std::fs::write(&path, &data).unwrap();
            matcher.file(&path).unwrap()
        });
        // The first 8 bytes are read apart from the chunks.
        for start in [0, 3, CHUNK + 2, CHUNK + 89] {
            data.fill(b' ');
            data[start..start + 11].copy_from_slice(b"EXAMPLE.com");
            std::fs::write(&path, &data).unwrap();
            assert!(matcher.file(&path).unwrap(), "{start}");
        }
        assert!(matcher.file(&base.join("absent")).is_err() && !matcher.readable_file(&base));
    }
}

//! The headers of an HTTP message.

use crate::text::is_space;
use std::io::{self, BufRead, Read};

pub(crate) const LONGEST_LINE: usize = 65536;
/// Header lines of a message, with the empty one.
pub(crate) const MOST_HEADERS: usize = 100;

/// One line with its end, at most one byte above the longest line.
pub(crate) fn read_line(stream: &mut impl BufRead) -> io::Result<Vec<u8>> {
    let mut line = Vec::new();
    stream.take(LONGEST_LINE as u64 + 1).read_until(b'\n', &mut line)?;
    Ok(line)
}

/// Each byte as one character.
pub(crate) fn latin1(data: &[u8]) -> String {
    data.iter().map(|b| char::from(*b)).collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Problem {
    LongLine,
    TooMany,
}

#[derive(Debug, Default)]
pub(crate) struct Headers(Vec<(String, String)>);

impl Headers {
    /// Read up to and with the empty line, or the end of the data.
    pub(crate) fn read(stream: &mut impl BufRead) -> io::Result<Result<Headers, Problem>> {
        let mut block = Vec::new();
        for count in 1.. {
            let line = read_line(stream)?;
            if line.len() > LONGEST_LINE {
                return Ok(Err(Problem::LongLine));
            } else if count > MOST_HEADERS {
                return Ok(Err(Problem::TooMany));
            } else if matches!(line[..], [] | [b'\n'] | [b'\r', b'\n']) {
                break;
            }
            block.extend(line);
        }
        Ok(Ok(Headers(parse(&latin1(&block)))))
    }

    /// The first header of this name, or an empty text.
    pub(crate) fn get(&self, name: &str) -> &str {
        self.all(name).next().unwrap_or_default()
    }

    pub(crate) fn all(&self, name: &str) -> impl Iterator<Item = &str> {
        let found = self.0.iter().filter(move |(known, _)| known.eq_ignore_ascii_case(name));
        found.map(|(_, value)| value.as_str())
    }
}

/// The headers in a block of lines. A line that is no header ends them.
fn parse(block: &str) -> Vec<(String, String)> {
    let mut headers: Vec<(String, String)> = Vec::new();
    // A lone carriage return ends a line too, so no header can hide another one.
    let block = block.replace("\r\n", "\n");
    let mut continues = false;
    for line in block.split(['\n', '\r']) {
        let continuation = line.starts_with([' ', '\t']);
        if continuation {
            if let Some((_, value)) = headers.last_mut().filter(|_| continues) {
                value.push('\n');
                value.push_str(line);
            }
            continue;
        }
        if line.starts_with("From ") {
            continues = false;
            continue;
        }
        match line.split_once(':') {
            Some((name, value)) if name.bytes().all(|b| matches!(b, 33..=126)) => {
                continues = !name.is_empty();
                if continues {
                    headers.push((name.to_owned(), value.to_owned()));
                }
            }
            _ => break,
        }
    }
    for (_, value) in &mut headers {
        *value = value.trim_start_matches([' ', '\t', '\n']).trim_end_matches('\n').to_owned();
    }
    headers
}

/// A whole number with an optional sign, and single underscores between digits. A number that does not fit is
/// the largest or smallest one.
pub(crate) fn whole_number(text: &str) -> Option<i64> {
    let text = text.trim_matches(is_space);
    let (negative, digits) = match text.strip_prefix(['-', '+']) {
        Some(digits) => (text.starts_with('-'), digits),
        None => (false, text),
    };
    let groups =
        digits.split('_').all(|group| !group.is_empty() && group.bytes().all(|b| b.is_ascii_digit()));
    // Longer numbers are not converted.
    if !groups || digits.len() > 4300 {
        return None;
    }
    let number = digits.replace('_', "").parse().unwrap_or(i64::MAX);
    Some(if negative { -number } else { number })
}

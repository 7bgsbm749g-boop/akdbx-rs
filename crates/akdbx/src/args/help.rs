//! The usage and help texts of a parser, wrapped for the terminal.

use super::{Action, Arg, Count, Parser};
use crate::text::{category, strip};
use icu_properties::props::GeneralCategory;

const HELP_POSITION: usize = 24;

fn terminal_width() -> usize {
    let columns = std::env::var("COLUMNS").ok().and_then(|value| value.trim().parse().ok());
    let columns = columns.filter(|columns| *columns > 0).or_else(output_columns);
    columns.unwrap_or(80)
}

#[cfg(unix)]
fn output_columns() -> Option<usize> {
    let size = rustix::termios::tcgetwinsize(std::io::stdout()).ok()?;
    (size.ws_col > 0).then_some(usize::from(size.ws_col))
}

#[cfg(not(unix))]
fn output_columns() -> Option<usize> {
    None
}

fn is_blank(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r' | '\u{b}' | '\u{c}')
}

fn width(text: &str) -> usize {
    text.chars().count()
}

/// Split a text where a line can end: at spaces, after a hyphen inside a word, and at a long dash.
fn chunks(text: &[char]) -> Vec<&[char]> {
    let word = |c: char| c == '_' || c.is_alphanumeric();
    let letter = |index: usize| {
        text.get(index).is_some_and(|c| word(*c) && category(*c) != GeneralCategory::DecimalNumber)
    };
    let before_dash =
        |index: usize| index > 0 && (word(text[index - 1]) || "!\"'&.,?".contains(text[index - 1]));
    // The end of a dash of two or more hyphens before a word.
    let dash = |index: usize| {
        let end = index + text[index..].iter().take_while(|c| **c == '-').count();
        (end >= index + 2 && text.get(end).is_some_and(|c| word(*c))).then_some(end)
    };
    let mut parts = Vec::new();
    let mut start = 0;
    while start < text.len() {
        let end = if is_blank(text[start]) {
            start + text[start..].iter().take_while(|c| is_blank(**c)).count()
        } else if let Some(end) = dash(start).filter(|_| before_dash(start)) {
            end
        } else {
            (start + 1..)
                .find_map(|index| {
                    let Some(c) = text.get(index) else { return Some(index) };
                    let hyphenated = *c == '-'
                        && index >= 2
                        && letter(index - 1)
                        && (letter(index - 2) || index >= 3 && text[index - 2] == '-' && letter(index - 3))
                        && letter(index + 1)
                        && (letter(index + 2) || text.get(index + 2) == Some(&'-') && letter(index + 3));
                    if hyphenated {
                        Some(index + 1)
                    } else {
                        (is_blank(*c) || before_dash(index) && dash(index).is_some()).then_some(index)
                    }
                })
                .unwrap_or(text.len())
        };
        parts.push(&text[start..end]);
        start = end;
    }
    parts
}

/// The lines of a text in this width.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let text: Vec<char> =
        text.split(is_blank).filter(|word| !word.is_empty()).collect::<Vec<_>>().join(" ").chars().collect();
    let mut parts = chunks(&text);
    parts.reverse();
    let mut lines = Vec::new();
    let blank = |part: &[char]| part.iter().all(|c| is_blank(*c));
    while !parts.is_empty() {
        if !lines.is_empty() && parts.last().is_some_and(|part| blank(part)) {
            parts.pop();
        }
        let (mut line, mut length) = (Vec::new(), 0);
        while let Some(part) = parts.last().copied().filter(|part| length + part.len() <= width) {
            length += part.len();
            line.push(part);
            parts.pop();
        }
        let room = width - length;
        if let Some(part) = parts.last_mut().filter(|part| part.len() > width && room > 0) {
            // A word that no line can hold is cut, after a hyphen when it has one.
            let hyphen = part[..room].iter().rposition(|c| *c == '-');
            let hyphen = hyphen.filter(|end| part[..*end].iter().any(|c| *c != '-'));
            let (first, rest) = part.split_at(hyphen.map_or(room, |end| end + 1));
            line.push(first);
            *part = rest;
        }
        if line.last().is_some_and(|part| blank(part)) {
            line.pop();
        }
        if !line.is_empty() {
            lines.push(line.concat().into_iter().collect());
        }
    }
    lines
}

impl Arg {
    fn metavar_text(&self) -> String {
        if let Some(metavar) = &self.metavar {
            metavar.clone()
        } else if let Some(choices) = &self.choices {
            format!("{{{}}}", choices.join(","))
        } else if self.is_option() {
            self.dest.to_uppercase()
        } else {
            self.dest.clone()
        }
    }

    fn values_text(&self) -> String {
        let name = self.metavar_text();
        match self.count {
            Count::None => String::new(),
            Count::One => name,
            Count::Optional => format!("[{name}]"),
            Count::Many => format!("{name} [{name} ...]"),
            Count::Rest => "...".to_owned(),
            Count::Command => format!("{name} ..."),
        }
    }

    fn usage_text(&self, bare: bool) -> String {
        if !self.is_option() {
            let text = self.values_text();
            let inner = text.strip_prefix('[').and_then(|text| text.strip_suffix(']'));
            return inner.filter(|_| bare).unwrap_or(&text).to_owned();
        }
        let text = match (&self.action, self.count) {
            (Action::Switch, _) => self.options.join(" | "),
            (_, Count::None) => self.options[0].clone(),
            _ => format!("{} {}", self.options[0], self.values_text()),
        };
        if self.required || bare { text } else { format!("[{text}]") }
    }

    fn invocation(&self) -> String {
        if !self.is_option() {
            return self.metavar_text();
        }
        let options = self.options.join(", ");
        if self.count == Count::None { options } else { format!("{options} {}", self.values_text()) }
    }
}

/// An entry of a help section: its indent, its name and its help.
struct Entry<'a> {
    indent: usize,
    name: String,
    help: Option<&'a str>,
}

impl Parser {
    /// The parts of the usage line, options first, and the number of option parts.
    fn usage_parts(&self) -> (Vec<String>, usize) {
        let mut done: Vec<bool> = self.args.iter().map(|arg| arg.hidden).collect();
        let group_of = |index: usize| self.exclusive.iter().find(|(_, group)| group.contains(&index));
        let mut options = Vec::new();
        let mut words = Vec::new();
        for positional in [true, false] {
            for index in 0..self.args.len() {
                if done[index] || self.args[index].is_option() == positional {
                    continue;
                }
                done[index] = true;
                let Some((required, group)) = group_of(index) else {
                    let parts = (None, vec![index]);
                    if positional {
                        words.push(parts)
                    } else {
                        options.push(parts)
                    }
                    continue;
                };
                let mut others = Vec::new();
                for other in group {
                    if self.args[*other].is_option() && !done[*other] {
                        done[*other] = true;
                        others.push(*other);
                    }
                }
                if positional {
                    others.push(index);
                    words.push((Some(*required), others));
                } else {
                    others.insert(0, index);
                    options.push((Some(*required), others));
                }
            }
        }
        let mut parts: Vec<String> = Vec::new();
        let mut option_parts = 0;
        let option_groups = options.len();
        for (place, (required, group)) in options.into_iter().chain(words).enumerate() {
            let together = group.len() > 1;
            let start = parts.len();
            let bare = together || required == Some(true);
            for index in &group {
                let arg = &self.args[*index];
                parts.push(arg.usage_text(if arg.is_option() { bare } else { together }));
            }
            if together {
                let required = required == Some(true);
                parts[start].insert(0, if required { '(' } else { '[' });
                let last = parts.len() - 1;
                parts[start..last].iter_mut().for_each(|part| part.push_str(" |"));
                parts[last].push(if required { ')' } else { ']' });
            }
            if place < option_groups {
                option_parts = parts.len();
            }
        }
        (parts, option_parts)
    }

    fn usage_lines(&self, columns: usize) -> String {
        const PREFIX: &str = "usage: ";
        let (parts, option_parts) = self.usage_parts();
        let prog = &self.prog;
        let one_line: Vec<&str> = std::iter::once(prog.as_str())
            .chain(parts.iter().map(String::as_str))
            .filter(|part| !part.is_empty())
            .collect();
        let one_line = one_line.join(" ");
        if PREFIX.len() + width(&one_line) <= columns {
            return format!("{PREFIX}{one_line}");
        }
        let lines = |parts: &[String], indent: usize, first: bool| {
            let mut lines: Vec<String> = Vec::new();
            let mut line: Vec<&str> = Vec::new();
            let mut length = if first { PREFIX.len() } else { indent };
            for part in parts {
                // `length` counts the space before this part.
                if length + width(part) > columns && !line.is_empty() {
                    lines.push(format!("{}{}", " ".repeat(indent), line.join(" ")));
                    line.clear();
                    length = indent;
                }
                line.push(part);
                length += width(part) + 1;
            }
            if !line.is_empty() {
                lines.push(format!("{}{}", " ".repeat(indent), line.join(" ")));
            }
            if first {
                lines[0].replace_range(..indent, "");
            }
            lines
        };
        let (options, words) = parts.split_at(option_parts);
        let with_prog =
            |parts: &[String]| std::iter::once(prog.clone()).chain(parts.iter().cloned()).collect::<Vec<_>>();
        let all = if (PREFIX.len() + width(prog)) as f64 <= 0.75 * columns as f64 {
            let indent = PREFIX.len() + width(prog) + 1;
            if !options.is_empty() {
                let mut all = lines(&with_prog(options), indent, true);
                all.extend(lines(words, indent, false));
                all
            } else {
                lines(&with_prog(words), indent, true)
            }
        } else {
            let indent = PREFIX.len();
            let mut all = lines(&parts, indent, false);
            if all.len() > 1 {
                all = lines(options, indent, false);
                all.extend(lines(words, indent, false));
            }
            all.insert(0, prog.clone());
            all
        };
        format!("{PREFIX}{}", all.join("\n"))
    }

    pub fn usage(&self) -> String {
        format!("{}\n", self.usage_lines(terminal_width().saturating_sub(2)))
    }

    pub fn help(&self) -> String {
        self.help_in(terminal_width().saturating_sub(2))
    }

    /// The help text with lines of at most this many characters.
    pub fn help_in(&self, columns: usize) -> String {
        let mut sections = [("positional arguments", Vec::new()), ("options", Vec::new())];
        for (index, arg) in self.args.iter().enumerate().filter(|(_, arg)| !arg.hidden) {
            let entries = &mut sections[usize::from(arg.is_option())].1;
            entries.push(Entry { indent: 2, name: arg.invocation(), help: arg.help.as_deref() });
            let commands = self.commands.iter().filter(|commands| commands.place == index);
            for command in commands.flat_map(|commands| &commands.items) {
                // A command without a help text is only in the list of names.
                if let Some(help) = &command.summary {
                    entries.push(Entry { indent: 4, name: command.name.clone(), help: Some(help) });
                }
            }
        }
        let entries = sections.iter().flat_map(|(_, entries)| entries);
        let longest = entries.map(|entry| width(&entry.name) + entry.indent).max().unwrap_or(0);
        let limit = HELP_POSITION.min(columns.saturating_sub(20).max(4));
        let place = (longest + 2).min(limit);
        let mut blocks = vec![self.usage_lines(columns)];
        if let Some(about) = &self.about {
            blocks.push(wrap(about, columns.max(11)).join("\n"));
        }
        for (title, entries) in &sections {
            if !entries.is_empty() {
                let entries: Vec<_> = entries.iter().map(|entry| entry.lines(place, columns)).collect();
                blocks.push(format!("{title}:\n{}", entries.join("\n")));
            }
        }
        format!("{}\n", blocks.join("\n\n"))
    }
}

impl Entry<'_> {
    fn lines(&self, place: usize, columns: usize) -> String {
        let indent = " ".repeat(self.indent);
        let head = format!("{indent}{}", self.name);
        let Some(help) = self.help.filter(|help| !strip(help).is_empty()) else { return head };
        let mut lines = Vec::new();
        let help = wrap(help, columns.saturating_sub(place).max(11));
        let mut help = help.iter();
        if width(&self.name) + self.indent + 2 <= place {
            let first = help.next().map_or("", String::as_str);
            lines.push(format!("{head}{}{first}", " ".repeat(place - width(&head))));
        } else {
            lines.push(head);
        }
        lines.extend(help.map(|line| format!("{}{line}", " ".repeat(place))));
        lines.join("\n")
    }
}

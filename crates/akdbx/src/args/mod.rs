//! Command-line parsers: options, positional arguments and commands below commands.
//!
//! The rules are those of Python's `argparse`, because scripts, services and agents call akdbx with them: an
//! option can be shortened while it stays unique, `--name=value` works, `--` ends the options, and an error
//! prints the usage of the command and ends with status 2.

mod help;
mod repr;

pub use repr::repr;

use crate::paths;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Flag(bool),
    Text(String),
    Path(PathBuf),
    Int(i64),
    Float(f64),
    List(Vec<Value>),
}

/// Why a value was refused.
pub enum Refusal {
    /// The text for the user.
    Text(String),
    /// `invalid TYPE value: ...`
    Type,
}

type Convert = fn(&OsStr) -> Result<Value, Refusal>;

/// The number of values that an argument takes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Count {
    None,
    One,
    Optional,
    Many,
    /// Every following word, also options.
    Rest,
    /// A command name and every following word.
    Command,
}

#[derive(Clone)]
enum Action {
    Store,
    /// Only once in a command line.
    StoreOnce,
    Append,
    Const(Value),
    /// `--name` and `--no-name`.
    Switch,
    Help,
    Version(&'static str),
}

/// One option or positional argument.
#[derive(Clone)]
pub struct Arg {
    options: Vec<String>,
    dest: String,
    count: Count,
    action: Action,
    type_name: &'static str,
    convert: Convert,
    choices: Option<Vec<String>>,
    metavar: Option<String>,
    default: Option<Value>,
    required: bool,
    help: Option<String>,
    hidden: bool,
}

pub struct Parser {
    /// The command's name, and later also the names of the commands above it.
    prog: String,
    name: String,
    /// The help text in the list of the command above.
    summary: Option<String>,
    about: Option<String>,
    args: Vec<Arg>,
    exclusive: Vec<(bool, Vec<usize>)>,
    commands: Option<Commands>,
}

struct Commands {
    /// The place among the arguments: it is a positional argument.
    place: usize,
    items: Vec<Parser>,
}

/// The end of the program without a command: a text for an output, and the status.
#[derive(Debug, PartialEq, Eq)]
pub struct Exit {
    pub status: i32,
    pub output: String,
    pub error: String,
}

/// The parsed arguments by their name.
#[derive(Clone, Debug, Default)]
pub struct Matches {
    values: HashMap<String, Option<Value>>,
}

fn text(value: &OsStr) -> Result<Value, Refusal> {
    // Bytes that are not UTF-8 cannot go into a request.
    Ok(Value::Text(value.to_str().ok_or_else(|| Refusal::Text("invalid text".to_owned()))?.to_owned()))
}

/// A whole number as Python reads it: spaces around it, a sign, and `_` between digits.
fn whole(value: &str, radix: u32) -> Option<i64> {
    let value = crate::text::strip(value);
    let (negative, digits) = match value.as_bytes().first()? {
        b'-' => (true, &value[1..]),
        b'+' => (false, &value[1..]),
        _ => (false, value),
    };
    let edge = |c: Option<char>| c.is_some_and(|c| c.is_digit(radix));
    if !edge(digits.chars().next()) || !edge(digits.chars().last()) || digits.contains("__") {
        return None;
    }
    let mut number: i64 = 0;
    for digit in digits.chars().filter(|c| *c != '_') {
        let digit = i64::from(digit.to_digit(radix)?);
        // A number beyond the range stays beyond every limit.
        number = number.saturating_mul(i64::from(radix)).saturating_add(digit);
    }
    Some(if negative { -number } else { number })
}

pub fn int(value: &OsStr) -> Result<Value, Refusal> {
    value.to_str().and_then(|value| whole(value, 10)).map(Value::Int).ok_or(Refusal::Type)
}

/// A decimal number, or one with the prefix `0x`, `0o` or `0b`.
pub fn any_int(value: &OsStr) -> Result<Value, Refusal> {
    let value = crate::text::strip(value.to_str().ok_or(Refusal::Type)?);
    let (sign, rest) = match value.strip_prefix(['-', '+']) {
        Some(rest) => (&value[..1], rest),
        None => ("", value),
    };
    let radix = match rest.get(..2).map(str::to_ascii_lowercase).as_deref() {
        Some("0x") => 16,
        Some("0o") => 8,
        Some("0b") => 2,
        _ => 10,
    };
    let number = if radix == 10 {
        // `010` could mean two numbers.
        let zeros = rest.len() > 1 && rest.starts_with('0') && !rest.chars().all(|c| matches!(c, '0' | '_'));
        if zeros { None } else { whole(value, 10) }
    } else {
        whole(&format!("{sign}{}", rest[2..].strip_prefix('_').unwrap_or(&rest[2..])), radix)
    };
    number.map(Value::Int).ok_or(Refusal::Type)
}

fn float(value: &OsStr) -> Result<Value, Refusal> {
    let value = crate::text::strip(value.to_str().ok_or(Refusal::Type)?);
    let between = |(index, _): (usize, &str)| {
        let digit = |c: Option<char>| c.is_some_and(|c| c.is_ascii_digit());
        digit(value[..index].chars().last()) && digit(value[index + 1..].chars().next())
    };
    if !value.match_indices('_').all(between) {
        return Err(Refusal::Type);
    }
    value.replace('_', "").parse().map(Value::Float).map_err(|_| Refusal::Type)
}

fn path(value: &OsStr) -> Result<Value, Refusal> {
    Ok(Value::Path(paths::clean(value)))
}

impl Arg {
    fn new(options: Vec<String>, dest: String) -> Arg {
        Arg {
            options,
            dest,
            count: Count::One,
            action: Action::Store,
            type_name: "str",
            convert: text,
            choices: None,
            metavar: None,
            default: None,
            required: false,
            help: None,
            hidden: false,
        }
    }

    /// A positional argument.
    pub fn word(name: &str) -> Arg {
        Arg { required: true, ..Arg::new(Vec::new(), name.to_owned()) }
    }

    /// An option with one value.
    pub fn option(name: &str) -> Arg {
        Arg::new(vec![name.to_owned()], name.trim_start_matches('-').replace('-', "_"))
    }

    /// An option without a value.
    pub fn flag(name: &str) -> Arg {
        let action = Action::Const(Value::Flag(true));
        Arg { count: Count::None, action, default: Some(Value::Flag(false)), ..Arg::option(name) }
    }

    /// The value stays unset without the option.
    pub fn undecided(mut self) -> Arg {
        self.default = None;
        self
    }

    /// An option that sets its value to false.
    pub fn off_flag(name: &str) -> Arg {
        let action = Action::Const(Value::Flag(false));
        Arg { action, default: Some(Value::Flag(true)), ..Arg::flag(name) }
    }

    /// `--name` and `--no-name`, on at first.
    pub fn switch(name: &str) -> Arg {
        let mut arg = Arg { action: Action::Switch, default: Some(Value::Flag(true)), ..Arg::flag(name) };
        arg.options.push(name.replacen("--", "--no-", 1));
        arg
    }

    /// An option that sets a fixed value.
    pub fn constant(name: &str, value: Value) -> Arg {
        Arg { action: Action::Const(value), default: None, ..Arg::flag(name) }
    }

    pub fn also(mut self, name: &str) -> Arg {
        self.options.push(name.to_owned());
        self
    }

    pub fn dest(mut self, dest: &str) -> Arg {
        self.dest = dest.to_owned();
        self
    }

    pub fn path(self) -> Arg {
        self.of("Path", path)
    }

    pub fn int(self) -> Arg {
        self.of("int", int)
    }

    pub fn float(self) -> Arg {
        self.of("float", float)
    }

    /// Read the value with this function. The name is for its error text.
    pub fn of(mut self, type_name: &'static str, convert: Convert) -> Arg {
        (self.type_name, self.convert) = (type_name, convert);
        self
    }

    pub fn choices(mut self, choices: &[&str]) -> Arg {
        self.choices = Some(choices.iter().map(|choice| (*choice).to_owned()).collect());
        self
    }

    pub fn metavar(mut self, metavar: &str) -> Arg {
        self.metavar = Some(metavar.to_owned());
        self
    }

    pub fn help(mut self, help: impl Into<String>) -> Arg {
        self.help = Some(help.into());
        self
    }

    /// Keep the option out of every help text.
    pub fn hidden(mut self) -> Arg {
        self.hidden = true;
        self
    }

    /// The value without the argument. A text goes through the type like a typed one.
    pub fn default(mut self, value: Value) -> Arg {
        self.default = Some(value);
        self
    }

    pub fn default_text(self, value: impl Into<String>) -> Arg {
        self.default(Value::Text(value.into()))
    }

    /// The environment variable is the default when it is set, also to an empty text.
    pub fn env(self, name: &str) -> Arg {
        match std::env::var_os(name) {
            None => self,
            Some(value) => self.default(match value.into_string() {
                Ok(text) => Value::Text(text),
                Err(value) => Value::Path(PathBuf::from(value)),
            }),
        }
    }

    /// The environment variable is the default when it is set and not empty.
    pub fn set_env(self, name: &str) -> Arg {
        if std::env::var_os(name).is_some_and(|value| !value.is_empty()) { self.env(name) } else { self }
    }

    pub fn required(mut self) -> Arg {
        self.required = true;
        self
    }

    /// The value may be missing.
    pub fn optional(mut self) -> Arg {
        (self.count, self.required) = (Count::Optional, false);
        self
    }

    /// One or more values.
    pub fn many(mut self) -> Arg {
        self.count = Count::Many;
        self
    }

    /// Every following word, also options.
    pub fn rest(mut self) -> Arg {
        (self.count, self.required) = (Count::Rest, false);
        self
    }

    /// The option can come many times; its values are a list.
    pub fn repeated(mut self) -> Arg {
        self.action = Action::Append;
        self
    }

    /// The option can come only once.
    pub fn once(mut self) -> Arg {
        self.action = Action::StoreOnce;
        self
    }

    fn is_option(&self) -> bool {
        !self.options.is_empty()
    }

    /// The name in an error text.
    fn name(&self) -> String {
        if self.is_option() {
            return self.options.join("/");
        }
        self.metavar.clone().unwrap_or_else(|| self.dest.clone())
    }

    fn pattern(&self) -> &'static str {
        match (self.count, self.is_option()) {
            (Count::None, true) => "([AO]{0})",
            (Count::None, false) => "((?:-*A){0}-*)",
            (Count::One, true) => "([A])",
            (Count::One, false) => "(-*A-*)",
            (Count::Optional, true) => "(A?)",
            (Count::Optional, false) => "(-*A?-*)",
            (Count::Many, true) => "(A+)",
            (Count::Many, false) => "(-*A[A-]*)",
            (Count::Rest, true) => "([AO]*)",
            (Count::Rest, false) => "(.*)",
            (Count::Command, _) => "(-*A[-AO]*)",
        }
    }

    fn error(&self, message: impl std::fmt::Display) -> String {
        format!("argument {}: {message}", self.name())
    }

    fn read(&self, word: &OsStr) -> Result<Value, String> {
        (self.convert)(word).map_err(|refusal| match refusal {
            Refusal::Text(message) => self.error(message),
            Refusal::Type => {
                let shown = repr(&word.to_string_lossy());
                self.error(format_args!("invalid {} value: {shown}", self.type_name))
            }
        })
    }

    fn check_choice(&self, value: &Value) -> Result<(), String> {
        match (&self.choices, value) {
            (Some(choices), Value::Text(value)) if !choices.contains(value) => {
                let choices = choices.join(", ");
                Err(self.error(format_args!("invalid choice: {} (choose from {choices})", repr(value))))
            }
            _ => Ok(()),
        }
    }

    /// The default after a command line without the argument.
    fn final_default(&self) -> Result<Option<Value>, String> {
        match &self.default {
            Some(Value::Text(text)) => self.read(OsStr::new(text)).map(Some),
            Some(Value::Path(path)) => self.read(path.as_os_str()).map(Some),
            other => Ok(other.clone()),
        }
    }
}

/// What an option word can mean.
struct Reading<'a> {
    /// `None` for an option that this parser does not know.
    arg: Option<usize>,
    option: String,
    /// Whether `=` separates the value.
    separated: bool,
    value: Option<&'a OsStr>,
}

/// The rest of a word after its first `count` bytes, which are ASCII.
fn after(word: &OsStr, count: usize) -> &OsStr {
    // SAFETY: the word is split just after an ASCII byte that came from its UTF-8 or WTF-8 form.
    unsafe { OsStr::from_encoded_bytes_unchecked(&word.as_encoded_bytes()[count..]) }
}

enum Stop {
    Error(String),
    Exit(Exit),
}

impl From<String> for Stop {
    fn from(message: String) -> Stop {
        Stop::Error(message)
    }
}

impl Parser {
    pub fn new(name: &str) -> Parser {
        let help = Arg {
            options: vec!["-h".to_owned(), "--help".to_owned()],
            action: Action::Help,
            default: None,
            help: Some("show this help message and exit".to_owned()),
            ..Arg::flag("--help")
        };
        Parser {
            prog: name.to_owned(),
            name: name.to_owned(),
            summary: None,
            about: None,
            args: vec![help],
            exclusive: Vec::new(),
            commands: None,
        }
    }

    pub fn summary(mut self, summary: impl Into<String>) -> Parser {
        self.summary = Some(summary.into());
        self
    }

    pub fn about(mut self, about: impl Into<String>) -> Parser {
        self.about = Some(about.into());
        self
    }

    pub fn arg(mut self, arg: Arg) -> Parser {
        self.args.push(arg);
        self
    }

    pub fn args(mut self, args: impl IntoIterator<Item = Arg>) -> Parser {
        self.args.extend(args);
        self
    }

    /// Add `--version`.
    pub fn version(self, version: &'static str) -> Parser {
        let help = Some("show program's version number and exit".to_owned());
        let version = Arg { action: Action::Version(version), default: None, help, ..Arg::flag("--version") };
        self.arg(version)
    }

    /// At most one of these options can come, or exactly one when `required`.
    pub fn one_of(mut self, required: bool, args: impl IntoIterator<Item = Arg>) -> Parser {
        let start = self.args.len();
        self.args.extend(args);
        self.exclusive.push((required, (start..self.args.len()).collect()));
        self
    }

    /// The commands below this one. `dest` names the argument that holds the command's name.
    pub fn commands(mut self, dest: &str, items: impl IntoIterator<Item = Parser>) -> Parser {
        let items: Vec<Parser> = items.into_iter().collect();
        let names = items.iter().map(|item| item.name.clone()).collect();
        let command = Arg { count: Count::Command, choices: Some(names), ..Arg::word(dest) };
        self.commands = Some(Commands { place: self.args.len(), items });
        self.arg(command)
    }

    /// Name every command with the commands above it.
    fn name_commands(&mut self) {
        if let Some(commands) = &mut self.commands {
            // Positional arguments before the command are part of its usage line.
            let before: String = self.args[..commands.place]
                .iter()
                .filter(|arg| !arg.is_option())
                .map(|arg| format!(" {}", arg.dest))
                .collect();
            for parser in &mut commands.items {
                parser.prog = format!("{}{before} {}", self.prog, parser.name);
                parser.name_commands();
            }
        }
    }

    /// The parser of a command, by the names of the commands above it and its own.
    pub fn command(&mut self, path: &[&str]) -> Option<&Parser> {
        self.name_commands();
        let mut parser = &*self;
        for name in path {
            let commands = parser.commands.as_ref()?;
            parser = commands.items.iter().find(|item| item.name == *name)?;
        }
        Some(parser)
    }

    pub fn parse(mut self, words: impl IntoIterator<Item = OsString>) -> Result<Matches, Exit> {
        self.name_commands();
        let words: Vec<OsString> = words.into_iter().collect();
        let (matches, extra) = self.parse_known(&words)?;
        if extra.is_empty() {
            return Ok(matches);
        }
        let extra: Vec<_> = extra.iter().map(|word| word.to_string_lossy()).collect();
        Err(self.error(&format!("unrecognized arguments: {}", extra.join(" "))))
    }

    /// Refuse the command line after the parse, with the usage.
    pub fn error(&self, message: &str) -> Exit {
        let error = format!("{}{}: error: {message}\n", self.usage(), self.prog);
        Exit { status: 2, output: String::new(), error }
    }

    /// Parse, and give the words that no argument took.
    pub fn parse_known(&self, words: &[OsString]) -> Result<(Matches, Vec<OsString>), Exit> {
        Run::new(self, words).finish().map_err(|stop| match stop {
            Stop::Error(message) => self.error(&message),
            Stop::Exit(exit) => exit,
        })
    }

    fn option_named(&self, name: &str) -> Option<usize> {
        self.args.iter().position(|arg| arg.options.iter().any(|option| option == name))
    }

    /// What a word means as an option. No meaning: it is a value.
    fn readings<'a>(&self, word: &'a OsStr) -> Vec<Reading<'a>> {
        let shown = word.to_string_lossy();
        if !shown.starts_with('-') {
            return Vec::new();
        }
        if let Some(arg) = self.option_named(&shown) {
            return vec![Reading {
                arg: Some(arg),
                option: shown.into_owned(),
                separated: false,
                value: None,
            }];
        }
        if shown.len() == 1 {
            return Vec::new();
        }
        let (name, value) = match shown.split_once('=') {
            Some((name, _)) if name.is_ascii() => (name.to_owned(), Some(after(word, name.len() + 1))),
            Some((name, _)) => (name.to_owned(), Some(OsStr::new(""))),
            None => (shown.clone().into_owned(), None),
        };
        if value.is_some()
            && let Some(arg) = self.option_named(&name)
        {
            return vec![Reading { arg: Some(arg), option: name, separated: true, value }];
        }
        let mut found = Vec::new();
        let long = shown.starts_with("--");
        for (index, arg) in self.args.iter().enumerate() {
            for option in &arg.options {
                let short = shown.chars().take(2).collect::<String>();
                if !long && *option == short {
                    let value = Some(after(word, short.len().min(word.len())));
                    found.push(Reading { arg: Some(index), option: option.clone(), separated: false, value });
                } else if option.starts_with(&name) {
                    let separated = value.is_some();
                    found.push(Reading { arg: Some(index), option: option.clone(), separated, value });
                }
            }
        }
        if !found.is_empty() {
            return found;
        }
        let number = shown[1..].trim_start_matches('.').starts_with(|c: char| c.is_ascii_digit());
        if number && !shown.starts_with("-..") || shown.contains(' ') {
            return Vec::new();
        }
        vec![Reading { arg: None, option: shown.into_owned(), separated: false, value: None }]
    }
}

/// One run over a command line.
struct Run<'a> {
    parser: &'a Parser,
    words: &'a [OsString],
    /// One letter for each word: `O` an option, `A` a value, `-` the end of the options.
    pattern: String,
    options: HashMap<usize, Vec<Reading<'a>>>,
    matches: Matches,
    seen: HashSet<usize>,
    given: HashSet<usize>,
    extra: Vec<OsString>,
    /// The words that a command below did not take.
    extra_below: Vec<OsString>,
}

/// The lengths of the groups of a pattern at the start of a text, and the length of the match.
fn lengths(pattern: &str, text: &str) -> Option<(Vec<usize>, usize)> {
    let found = Regex::new(&format!("^(?:{pattern})")).expect("a pattern").captures(text)?;
    let groups = found.iter().skip(1).map(|group| group.map_or(0, |group| group.len())).collect();
    Some((groups, found[0].len()))
}

impl<'a> Run<'a> {
    fn new(parser: &'a Parser, words: &'a [OsString]) -> Run<'a> {
        let (mut pattern, mut options) = (String::new(), HashMap::new());
        for (index, word) in words.iter().enumerate() {
            if pattern.contains('-') {
                pattern.push('A');
            } else if word == "--" {
                pattern.push('-');
            } else {
                let readings = parser.readings(word);
                pattern.push(if readings.is_empty() { 'A' } else { 'O' });
                if !readings.is_empty() {
                    options.insert(index, readings);
                }
            }
        }
        let mut matches = Matches::default();
        for arg in parser.args.iter().filter(|arg| arg.stores()) {
            matches.values.entry(arg.dest.clone()).or_insert_with(|| arg.default.clone());
        }
        Run {
            parser,
            words,
            pattern,
            options,
            matches,
            seen: HashSet::new(),
            given: HashSet::new(),
            extra: Vec::new(),
            extra_below: Vec::new(),
        }
    }

    fn finish(mut self) -> Result<(Matches, Vec<OsString>), Stop> {
        let parser = self.parser;
        let mut words_left: Vec<usize> =
            (0..parser.args.len()).filter(|index| !parser.args[*index].is_option()).collect();
        let last = self.options.keys().max().copied();
        let mut start = 0;
        while last.is_some_and(|last| start <= last) {
            let next = (start..self.words.len()).find(|index| self.options.contains_key(index));
            let next = next.unwrap_or(self.words.len());
            if start != next {
                let end = self.take_words(&mut words_left, start)?;
                if end > start {
                    start = end;
                    continue;
                }
            }
            if !self.options.contains_key(&start) {
                self.extra.extend_from_slice(&self.words[start..next]);
                start = next;
            }
            start = self.take_option(start)?;
        }
        let end = self.take_words(&mut words_left, start)?;
        self.extra.extend_from_slice(&self.words[end..]);
        self.check_missing()?;
        self.extra.append(&mut self.extra_below);
        Ok((self.matches, self.extra))
    }

    fn check_missing(&mut self) -> Result<(), Stop> {
        let mut missing = Vec::new();
        for (index, arg) in self.parser.args.iter().enumerate() {
            if self.seen.contains(&index) {
                continue;
            }
            if arg.required {
                missing.push(arg.name());
            } else if arg.stores() && self.matches.values.get(&arg.dest) == Some(&arg.default) {
                self.matches.values.insert(arg.dest.clone(), arg.final_default()?);
            }
        }
        if !missing.is_empty() {
            let missing = missing.join(", ");
            return Err(format!("the following arguments are required: {missing}").into());
        }
        for (required, group) in &self.parser.exclusive {
            if *required && !group.iter().any(|index| self.given.contains(index)) {
                let args = group.iter().map(|index| &self.parser.args[*index]);
                let names: Vec<String> = args.filter(|arg| !arg.hidden).map(Arg::name).collect();
                return Err(format!("one of the arguments {} is required", names.join(" ")).into());
            }
        }
        Ok(())
    }

    /// The number of the following words that an option takes.
    fn count(&self, arg: &Arg, pattern: &str) -> Result<usize, Stop> {
        if let Some((groups, _)) = lengths(arg.pattern(), pattern) {
            return Ok(groups[0]);
        }
        Err(arg
            .error(match arg.count {
                Count::Optional => "expected at most one argument",
                Count::Many => "expected at least one argument",
                _ => "expected one argument",
            })
            .into())
    }

    fn take_option(&mut self, start: usize) -> Result<usize, Stop> {
        let parser = self.parser;
        let readings = self.options.remove(&start).unwrap_or_default();
        self.options.insert(start, Vec::new());
        let word = &self.words[start];
        if readings.len() > 1 {
            let options: Vec<&str> = readings.iter().map(|reading| reading.option.as_str()).collect();
            let word = word.to_string_lossy();
            return Err(format!("ambiguous option: {word} could match {}", options.join(", ")).into());
        }
        let Some(mut reading) = readings.into_iter().next() else { return Ok(start + 1) };
        let mut taken: Vec<(usize, &[OsString], String)> = Vec::new();
        let one: [OsString; 1];
        let stop = loop {
            let Some(index) = reading.arg else {
                self.extra.push(word.clone());
                return Ok(start + 1);
            };
            let arg = &parser.args[index];
            let Some(value) = reading.value else {
                let count = self.count(arg, &self.pattern[start + 1..])?;
                taken.push((index, &self.words[start + 1..start + 1 + count], reading.option));
                break start + 1 + count;
            };
            let ignored = || {
                let value = repr(&value.to_string_lossy());
                Stop::Error(arg.error(format_args!("ignored explicit argument {value}")))
            };
            let count = self.count(arg, "A")?;
            if count == 0 && !reading.option.starts_with("--") && !value.is_empty() {
                // `-xy` is `-x -y` when `-x` takes no value.
                let shown = value.to_string_lossy();
                if reading.separated || shown.starts_with('-') {
                    return Err(ignored());
                }
                taken.push((index, &[], reading.option));
                let letter: String = shown.chars().take(1).collect();
                let option = format!("-{letter}");
                let Some(next) = parser.option_named(&option) else {
                    self.extra.push(format!("-{shown}").into());
                    break start + 1;
                };
                let rest = after(value, letter.len());
                let separated = rest.as_encoded_bytes().first() == Some(&b'=');
                let rest = if separated { after(rest, 1) } else { rest };
                let value = (separated || !rest.is_empty()).then_some(rest);
                reading = Reading { arg: Some(next), option, separated, value };
            } else if count == 1 {
                one = [value.to_owned()];
                taken.push((index, &one, reading.option));
                break start + 1;
            } else {
                return Err(ignored());
            }
        };
        for (index, words, option) in taken {
            self.take(index, words, &option)?;
        }
        Ok(stop)
    }

    /// Give the words from here to as many positional arguments as can match.
    fn take_words(&mut self, left: &mut Vec<usize>, mut start: usize) -> Result<usize, Stop> {
        let parser = self.parser;
        let pattern = &self.pattern[start..];
        let mut counts = Vec::new();
        for count in (1..=left.len()).rev() {
            let joined: String = left[..count].iter().map(|index| parser.args[*index].pattern()).collect();
            if let Some((groups, end)) = lengths(&joined, pattern) {
                counts = groups;
                if pattern[end..].starts_with('O') {
                    // An argument that can be empty waits for the words after the option.
                    while counts.last() == Some(&0) {
                        counts.pop();
                    }
                }
                break;
            }
        }
        for (index, count) in left.drain(..counts.len()).zip(counts).collect::<Vec<_>>() {
            let mut words = self.words[start..start + count].to_vec();
            let marked = match parser.args[index].count {
                Count::Command => self.pattern[start..].starts_with('-'),
                Count::Rest => false,
                _ => self.pattern[start..start + count].contains('-'),
            };
            if marked && let Some(mark) = words.iter().position(|word| word == "--") {
                words.remove(mark);
            }
            start += count;
            self.take(index, &words, "")?;
        }
        Ok(start)
    }

    fn take(&mut self, index: usize, words: &[OsString], option: &str) -> Result<(), Stop> {
        let arg = &self.parser.args[index];
        self.seen.insert(index);
        let value = match (arg.count, words) {
            (Count::Optional, []) if arg.is_option() => None,
            (Count::Optional, []) => arg.final_default()?,
            (Count::One | Count::Optional, [word]) => {
                let value = arg.read(word)?;
                arg.check_choice(&value)?;
                Some(value)
            }
            (Count::Command, [name, ..]) => {
                arg.check_choice(&Value::Text(name.to_string_lossy().into_owned()))?;
                None
            }
            _ => {
                let values = words.iter().map(|word| arg.read(word)).collect::<Result<Vec<_>, _>>()?;
                if arg.count != Count::Rest {
                    values.iter().try_for_each(|value| arg.check_choice(value))?;
                }
                Some(Value::List(values))
            }
        };
        if arg.is_option() || !words.is_empty() {
            self.given.insert(index);
            for (_, group) in &self.parser.exclusive {
                let other = |other: &&usize| **other != index && self.given.contains(other);
                if group.contains(&index)
                    && let Some(other) = group.iter().find(other)
                {
                    let other = self.parser.args[*other].name();
                    return Err(arg.error(format_args!("not allowed with argument {other}")).into());
                }
            }
        }
        self.act(arg, value, words, option)
    }

    fn act(&mut self, arg: &Arg, value: Option<Value>, words: &[OsString], option: &str) -> Result<(), Stop> {
        if arg.count == Count::Command {
            return self.run_command(arg, words);
        }
        let value = match &arg.action {
            Action::Store => value,
            Action::StoreOnce => {
                if self.matches.values.get(&arg.dest).is_some_and(Option::is_some) {
                    return Err(format!("give {} exactly once", arg.name()).into());
                }
                value
            }
            Action::Append => {
                let mut items = match self.matches.values.remove(&arg.dest).flatten() {
                    Some(Value::List(items)) => items,
                    _ => Vec::new(),
                };
                items.extend(value);
                Some(Value::List(items))
            }
            Action::Const(value) => Some(value.clone()),
            Action::Switch => Some(Value::Flag(!option.starts_with("--no-"))),
            Action::Help => {
                let output = self.parser.help();
                return Err(Stop::Exit(Exit { status: 0, output, error: String::new() }));
            }
            Action::Version(version) => {
                let output = format!("{version}\n");
                return Err(Stop::Exit(Exit { status: 0, output, error: String::new() }));
            }
        };
        self.matches.values.insert(arg.dest.clone(), value);
        Ok(())
    }

    fn run_command(&mut self, arg: &Arg, words: &[OsString]) -> Result<(), Stop> {
        let name = words[0].to_string_lossy().into_owned();
        let commands = self.parser.commands.iter().flat_map(|commands| &commands.items);
        let Some(parser) = commands.into_iter().find(|item| item.name == name) else {
            return Ok(());
        };
        self.matches.values.insert(arg.dest.clone(), Some(Value::Text(name)));
        let (below, extra) = parser.parse_known(&words[1..]).map_err(Stop::Exit)?;
        self.matches.values.extend(below.values);
        self.extra_below.extend(extra);
        Ok(())
    }
}

impl Arg {
    /// Whether the argument has a value in the result.
    fn stores(&self) -> bool {
        !matches!(self.action, Action::Help | Action::Version(_))
    }
}

impl Matches {
    fn get(&self, name: &str) -> Option<&Value> {
        self.values.get(name)?.as_ref()
    }

    /// Whether the command has this argument.
    pub fn has(&self, name: &str) -> bool {
        self.values.contains_key(name)
    }

    pub fn is_set(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    pub fn text(&self, name: &str) -> Option<&str> {
        match self.get(name)? {
            Value::Text(value) => Some(value),
            _ => None,
        }
    }

    /// A required text, or an empty one.
    pub fn word(&self, name: &str) -> &str {
        self.text(name).unwrap_or_default()
    }

    pub fn flag(&self, name: &str) -> bool {
        self.get(name) == Some(&Value::Flag(true))
    }

    pub fn path(&self, name: &str) -> Option<&Path> {
        match self.get(name)? {
            Value::Path(value) => Some(value),
            _ => None,
        }
    }

    pub fn int(&self, name: &str) -> Option<i64> {
        match self.get(name)? {
            Value::Int(value) => Some(*value),
            _ => None,
        }
    }

    pub fn float(&self, name: &str) -> Option<f64> {
        match self.get(name)? {
            Value::Float(value) => Some(*value),
            Value::Int(value) => Some(*value as f64),
            _ => None,
        }
    }

    pub fn list(&self, name: &str) -> &[Value] {
        match self.get(name) {
            Some(Value::List(values)) => values,
            _ => &[],
        }
    }

    /// The texts of a list.
    pub fn texts(&self, name: &str) -> Vec<&str> {
        let values = self.list(name).iter();
        values
            .filter_map(|value| if let Value::Text(text) = value { Some(text.as_str()) } else { None })
            .collect()
    }

    /// The paths of a list.
    pub fn paths(&self, name: &str) -> Vec<&Path> {
        let values = self.list(name).iter();
        values
            .filter_map(|value| if let Value::Path(path) = value { Some(path.as_path()) } else { None })
            .collect()
    }

    pub fn set(&mut self, name: &str, value: Option<Value>) {
        self.values.insert(name.to_owned(), value);
    }

    /// Every argument, for a comparison.
    pub fn values(&self) -> impl Iterator<Item = (&str, Option<&Value>)> {
        self.values.iter().map(|(name, value)| (name.as_str(), value.as_ref()))
    }
}

#[cfg(test)]
mod tests;

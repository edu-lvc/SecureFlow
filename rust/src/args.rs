//! Command-line parsing and help in the style of Python's `argparse`, which the scripts and
//! CI jobs that call this tool already depend on.

use crate::py;
use std::collections::HashMap;

#[derive(PartialEq, Clone, Copy)]
enum Kind {
    Value,
    Int,
    Append,
    Flag,
}

#[derive(Clone)]
pub struct Opt {
    flag: &'static str,
    kind: Kind,
    metavar: Option<&'static str>,
    required: bool,
    default: Option<String>,
    choices: Vec<String>,
    help: String,
}

pub fn opt(flag: &'static str, help: &str) -> Opt {
    Opt { flag, kind: Kind::Value, metavar: None, required: false, default: None, choices: vec![], help: help.into() }
}
pub fn flag(name: &'static str, help: &str) -> Opt {
    Opt { kind: Kind::Flag, ..opt(name, help) }
}

impl Opt {
    pub fn required(mut self) -> Opt {
        self.required = true;
        self
    }
    pub fn default(mut self, value: &str) -> Opt {
        self.default = Some(value.into());
        self
    }
    pub fn choices<S: ToString>(mut self, values: &[S]) -> Opt {
        self.choices = values.iter().map(S::to_string).collect();
        self
    }
    pub fn metavar(mut self, value: &'static str) -> Opt {
        self.metavar = Some(value);
        self
    }
    pub fn int(mut self) -> Opt {
        self.kind = Kind::Int;
        self
    }
    pub fn repeatable(mut self) -> Opt {
        self.kind = Kind::Append;
        self
    }
    /// `--root ROOT`
    fn invocation(&self) -> String {
        if self.kind == Kind::Flag {
            return self.flag.into();
        }
        let value = if !self.choices.is_empty() {
            format!("{{{}}}", self.choices.join(","))
        } else {
            self.metavar.map_or_else(|| self.flag[2..].replace('-', "_").to_uppercase(), String::from)
        };
        format!("{} {}", self.flag, value)
    }
}

pub struct Command {
    pub name: &'static str,
    pub help: String,
    /// Whether the help text is repeated as the description of the command.
    pub described: bool,
    pub abbreviations: bool,
    pub options: Vec<Opt>,
    pub run: fn(&Args) -> py::Result<i32>,
}

#[derive(Default)]
pub struct Args(HashMap<&'static str, Vec<String>>);

impl Args {
    pub fn get(&self, flag: &str) -> Option<&str> {
        self.0.get(flag).and_then(|v| v.last()).map(String::as_str)
    }
    /// Like `get`, without empty values.
    pub fn set(&self, flag: &str) -> Option<&str> {
        self.get(flag).filter(|v| !v.is_empty())
    }
    /// An option that has a default or is required.
    pub fn value(&self, flag: &str) -> &str {
        self.get(flag).unwrap_or_default()
    }
    pub fn all(&self, flag: &str) -> &[String] {
        self.0.get(flag).map_or(&[], |v| v.as_slice())
    }
    pub fn has(&self, flag: &str) -> bool {
        self.0.contains_key(flag)
    }
    pub fn int(&self, flag: &str) -> Option<i64> {
        self.get(flag).and_then(|v| parse_int(v))
    }
}

/// `int(text)`
fn parse_int(text: &str) -> Option<i64> {
    let text = py::strip(text);
    let digits = text.strip_prefix(['-', '+']).unwrap_or(text);
    if digits.starts_with('_') || digits.ends_with('_') || digits.contains("__") {
        return None;
    }
    text.replace('_', "").parse().ok()
}

pub struct Program {
    pub name: String,
    pub description: &'static str,
    pub version: String,
    pub commands: Vec<Command>,
}

/// What to do instead of running a command.
pub enum Stop {
    Print(String),
    Usage(String),
}

fn width() -> usize {
    py::env("COLUMNS").and_then(|v| v.parse::<usize>().ok()).filter(|w| *w > 0).unwrap_or(80).saturating_sub(2).max(11)
}

/// Lines of at most `limit` characters, joined with `indent`.
fn fill(parts: &[String], indent: usize, prefix: usize, limit: usize) -> String {
    let mut lines: Vec<String> = vec![String::new()];
    let mut length = prefix;
    for part in parts {
        let line = lines.last_mut().unwrap();
        if length + 1 + part.len() > limit + 1 && !line.is_empty() {
            lines.push(part.clone());
            length = indent + part.len() + 1;
        } else {
            if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(part);
            length += part.len() + 1;
        }
    }
    lines.join(&format!("\n{}", " ".repeat(indent)))
}

/// `textwrap.wrap`: words may also break after a hyphen between letters.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut chunks: Vec<(String, bool)> = Vec::new();
    for word in text.split_whitespace() {
        let chars: Vec<char> = word.chars().collect();
        let mut piece = String::new();
        let mut first = true;
        for (i, c) in chars.iter().enumerate() {
            piece.push(*c);
            let letter = |k: Option<usize>| k.and_then(|k| chars.get(k)).is_some_and(|c| c.is_alphabetic());
            let word_char = |k: Option<usize>| k.and_then(|k| chars.get(k)).is_some_and(|c| c.is_alphanumeric());
            if *c == '-' && letter(i.checked_sub(1)) && word_char(i.checked_sub(2)) && word_char(Some(i + 1)) && letter(Some(i + 2)) {
                chunks.push((std::mem::take(&mut piece), first));
                first = false;
            }
        }
        if !piece.is_empty() {
            chunks.push((piece, first));
        }
    }
    let mut lines: Vec<String> = Vec::new();
    for (piece, spaced) in chunks {
        match lines.last_mut() {
            Some(line) if py::len(line) + usize::from(spaced) + py::len(&piece) <= width => {
                if spaced {
                    line.push(' ');
                }
                line.push_str(&piece);
            }
            _ => lines.push(piece),
        }
    }
    lines
}

/// Rows of an option list; `indent` is the depth of each row.
fn table(rows: &[(usize, String, String)]) -> String {
    let widest = rows.iter().map(|(indent, name, _)| indent + py::len(name)).max().unwrap_or(0);
    let column = (widest + 2).min(24);
    let mut out = String::new();
    for (indent, name, help) in rows {
        let mut line = format!("{}{}", " ".repeat(*indent), name);
        let lines = wrap(help, width().saturating_sub(column).max(11));
        if lines.is_empty() {
            out += &(line + "\n");
            continue;
        }
        if py::len(&line) + 2 > column {
            out += &(line + "\n");
            line = String::new();
        }
        for text in lines {
            out += &format!("{:<column$}{}\n", line, text);
            line.clear();
        }
    }
    out
}

impl Command {
    fn usage(&self, program: &str) -> String {
        let prog = format!("{} {}", program, self.name);
        let mut parts = vec!["[-h]".to_string()];
        for option in &self.options {
            let text = option.invocation();
            if option.required {
                parts.extend(text.split(' ').map(String::from));
            } else {
                parts.push(format!("[{}]", text));
            }
        }
        usage(&prog, parts, vec![])
    }
    fn full_help(&self, program: &str) -> String {
        let mut out = self.usage(program) + "\n";
        if self.described {
            out += &format!("{}\n\n", wrap(&self.help, width()).join("\n"));
        }
        let mut rows = vec![(2, "-h, --help".to_string(), "show this help message and exit".to_string())];
        rows.extend(self.options.iter().map(|o| (2, o.invocation(), o.help.clone())));
        out + "options:\n" + &table(&rows)
    }
}

fn usage(prog: &str, options: Vec<String>, positional: Vec<String>) -> String {
    let flat: Vec<String> = [vec![prog.to_string()], options.clone(), positional.clone()].concat();
    let line = flat.join(" ");
    if 7 + line.len() <= width() {
        return format!("usage: {}\n", line);
    }
    let long = 7 + prog.len() > width() * 3 / 4;
    let indent = if long { 7 } else { 7 + prog.len() + 1 };
    let mut head = vec![prog.to_string()];
    let mut text;
    if long {
        text = format!("{}\n{}", prog, " ".repeat(indent)) + &fill(&options, indent, indent, width());
    } else {
        head.extend(options);
        text = fill(&head, indent, 7, width());
    }
    if !positional.is_empty() {
        text += &format!("\n{}{}", " ".repeat(indent), fill(&positional, indent, indent, width()));
    }
    format!("usage: {}\n", text)
}

fn looks_like_option(text: &str) -> bool {
    let negative_number = text.strip_prefix('-').is_some_and(|n| !n.is_empty() && n.parse::<f64>().is_ok() && n.starts_with(|c: char| c.is_ascii_digit() || c == '.'));
    text.len() > 1 && text.starts_with('-') && !negative_number && !text.contains(' ')
}

fn choice_error(name: &str, value: &str, choices: &[String]) -> String {
    format!("argument {}: invalid choice: {} (choose from {})", name, py::repr(value), choices.join(", "))
}

impl Program {
    fn usage(&self) -> String {
        let names: Vec<&str> = self.commands.iter().map(|c| c.name).collect();
        usage(&self.name, vec!["[-h]".into(), "[--version]".into()], vec![format!("{{{}}}", names.join(",")), "...".into()])
    }
    pub fn full_help(&self) -> String {
        let names: Vec<&str> = self.commands.iter().map(|c| c.name).collect();
        let mut rows = vec![(2, format!("{{{}}}", names.join(",")), String::new())];
        rows.extend(self.commands.iter().map(|c| (4, c.name.to_string(), c.help.clone())));
        let options = [(2, "-h, --help".to_string(), "show this help message and exit".to_string()), (2, "--version".to_string(), "show program's version number and exit".to_string())];
        // Both groups share one help column.
        let all: Vec<_> = rows.iter().chain(&options).cloned().collect();
        let text = table(&all);
        let split = text.find("  -h, --help").unwrap();
        format!(
            "{}\n{}\n\npositional arguments:\n{}\noptions:\n{}",
            self.usage(),
            wrap(self.description, width()).join("\n"),
            &text[..split],
            &text[split..]
        )
    }
    fn stop(&self, message: String) -> Stop {
        Stop::Usage(format!("{}{}: error: {}\n", self.usage(), self.name, message))
    }

    pub fn parse(&self, argv: &[String]) -> Result<(&Command, Args), Stop> {
        let mut unknown: Vec<String> = Vec::new();
        let mut at = 0;
        let command = loop {
            let Some(arg) = argv.get(at) else {
                return Err(self.stop("the following arguments are required: command".into()));
            };
            at += 1;
            if arg == "-h" || (arg.len() > 2 && "--help".starts_with(arg.as_str())) {
                return Err(Stop::Print(self.full_help()));
            }
            if arg.len() > 2 && "--version".starts_with(arg.as_str()) {
                return Err(Stop::Print(format!("{}\n", self.version)));
            }
            if looks_like_option(arg) {
                unknown.push(arg.clone());
                continue;
            }
            match self.commands.iter().find(|c| c.name == arg) {
                Some(command) => break command,
                None => {
                    let names: Vec<String> = self.commands.iter().map(|c| c.name.to_string()).collect();
                    return Err(self.stop(choice_error("command", arg, &names)));
                }
            }
        };
        let args = self.parse_command(command, &argv[at..], &mut unknown)?;
        if !unknown.is_empty() {
            return Err(self.stop(format!("unrecognized arguments: {}", unknown.join(" "))));
        }
        Ok((command, args))
    }

    fn parse_command(&self, command: &Command, argv: &[String], unknown: &mut Vec<String>) -> Result<Args, Stop> {
        parse_options(&command.options, command.abbreviations, true, argv, unknown).map_err(|halt| match halt {
            Halt::Help => Stop::Print(command.full_help(&self.name)),
            Halt::Error(message) => {
                Stop::Usage(format!("{}{} {}: error: {}\n", command.usage(&self.name), self.name, command.name, message))
            }
        })
    }
}

pub enum Halt {
    Help,
    Error(String),
}

/// Read the options of one command. Everything that is not an option goes to `unknown`.
pub fn parse_options(options: &[Opt], abbreviations: bool, helps: bool, argv: &[String], unknown: &mut Vec<String>) -> Result<Args, Halt> {
    let stop = Halt::Error;
    let mut args = Args::default();
    let mut at = 0;
    while let Some(arg) = argv.get(at) {
        at += 1;
        if arg == "--" {
            unknown.extend(argv[at..].iter().cloned());
            break;
        }
        let (name, inline) = match arg.split_once('=') {
            Some((name, value)) if arg.starts_with("--") => (name, Some(value.to_string())),
            _ => (arg.as_str(), None),
        };
        let exact = options.iter().find(|o| o.flag == name);
        let mut candidates: Vec<&Opt> = exact.into_iter().collect();
        if helps && (name == "-h" || name == "--help") {
            return Err(Halt::Help);
        }
        if exact.is_none() && abbreviations && name.len() > 2 && name.starts_with("--") {
            candidates = options.iter().filter(|o| o.flag.starts_with(name)).collect();
            let help = helps && "--help".starts_with(name);
            if candidates.len() + usize::from(help) > 1 {
                let mut names: Vec<&str> = candidates.iter().map(|o| o.flag).collect();
                if help {
                    names.insert(0, "--help");
                }
                return Err(stop(format!("ambiguous option: {} could match {}", arg, names.join(", "))));
            }
            if help {
                return Err(Halt::Help);
            }
        }
        let Some(option) = candidates.first() else {
            unknown.push(arg.clone());
            continue;
        };
        if option.kind == Kind::Flag {
            if let Some(value) = inline {
                return Err(stop(format!("argument {}: ignored explicit argument {}", option.flag, py::repr(&value))));
            }
            args.0.insert(option.flag, vec![]);
            continue;
        }
        let value = match inline {
            Some(value) => value,
            None => match argv.get(at).filter(|v| !looks_like_option(v)) {
                Some(value) => {
                    at += 1;
                    value.clone()
                }
                None => return Err(stop(format!("argument {}: expected one argument", option.flag))),
            },
        };
        if option.kind == Kind::Int && parse_int(&value).is_none() {
            return Err(stop(format!("argument {}: invalid int value: {}", option.flag, py::repr(&value))));
        }
        if !option.choices.is_empty() && !option.choices.contains(&value) {
            return Err(stop(choice_error(option.flag, &value, &option.choices)));
        }
        args.0.entry(option.flag).or_default().push(value);
    }
    let missing: Vec<&str> = options.iter().filter(|o| o.required && !args.has(o.flag)).map(|o| o.flag).collect();
    if !missing.is_empty() {
        return Err(stop(format!("the following arguments are required: {}", missing.join(", "))));
    }
    for option in options {
        if let (false, Some(value)) = (args.has(option.flag), &option.default) {
            args.0.insert(option.flag, vec![value.clone()]);
        }
    }
    Ok(args)
}

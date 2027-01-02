//! Small equivalents of the Python standard library where the exact behavior is visible in
//! reports: line splitting, `repr`, path resolution, text files and error messages.

use sha2::{Digest, Sha256};
use std::fmt;
use std::path::{Component, Path, PathBuf};

/// An error whose message is shown to the user; the program then exits with code 3.
#[derive(Debug, Clone, PartialEq)]
pub struct Error(pub String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
impl From<String> for Error {
    fn from(text: String) -> Error {
        Error(text)
    }
}
impl From<&str> for Error {
    fn from(text: &str) -> Error {
        Error(text.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Error>;

#[macro_export]
macro_rules! fail {
    ($($arg:tt)*) => { return Err($crate::py::Error(format!($($arg)*))) };
}

/// Print a line. A closed pipe is not an error.
#[macro_export]
macro_rules! out {
    ($($arg:tt)*) => {{ use std::io::Write; let _ = writeln!(std::io::stdout(), $($arg)*); }};
}
#[macro_export]
macro_rules! err {
    ($($arg:tt)*) => {{ use std::io::Write; let _ = writeln!(std::io::stderr(), $($arg)*); }};
}

pub fn sha256(data: impl AsRef<[u8]>) -> String {
    hex(&Sha256::digest(data.as_ref()))
}

pub fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

pub fn hmac_sha256(key: &[u8], message: &[u8]) -> String {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let pad = |value: u8| block.iter().map(|b| b ^ value).collect::<Vec<u8>>();
    let inner = Sha256::new().chain_update(pad(0x36)).chain_update(message).finalize();
    hex(&Sha256::new().chain_update(pad(0x5c)).chain_update(inner).finalize())
}

/// `str.isspace` for one character, which includes the ASCII separators.
pub fn is_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}
pub fn strip(text: &str) -> &str {
    text.trim_matches(is_space)
}
pub fn lstrip(text: &str) -> &str {
    text.trim_start_matches(is_space)
}
pub fn rstrip(text: &str) -> &str {
    text.trim_end_matches(is_space)
}
/// `" ".join(text.split())`
pub fn squeeze(text: &str) -> String {
    text.split(is_space).filter(|part| !part.is_empty()).collect::<Vec<_>>().join(" ")
}

/// `str.splitlines()`
pub fn splitlines(text: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let mut start = 0;
    let mut chars = text.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if !matches!(c, '\n' | '\r' | '\u{b}' | '\u{c}' | '\u{1c}'..='\u{1e}' | '\u{85}' | '\u{2028}' | '\u{2029}') {
            continue;
        }
        lines.push(&text[start..i]);
        start = i + c.len_utf8();
        if c == '\r' && matches!(chars.peek(), Some((_, '\n'))) {
            chars.next();
            start += 1;
        }
    }
    if start < text.len() {
        lines.push(&text[start..]);
    }
    lines
}

/// Lines as editors count them: only "\n" and "\r\n" end a line. Form feeds and Unicode
/// separators do not, unlike in `splitlines`.
pub fn lines(text: &str) -> Vec<&str> {
    text.lines().collect()
}

/// The first `count` characters.
pub fn head(text: &str, count: usize) -> &str {
    text.char_indices().nth(count).map_or(text, |(i, _)| &text[..i])
}
/// The last `count` characters.
pub fn tail(text: &str, count: usize) -> &str {
    let total = text.chars().count();
    if total <= count {
        return text;
    }
    text.char_indices().nth(total - count).map_or(text, |(i, _)| &text[i..])
}
pub fn len(text: &str) -> usize {
    text.chars().count()
}

/// `str.isprintable` for one character: no controls, formats, private use or odd spaces.
/// Unassigned characters are not recognized.
pub fn printable(c: char) -> bool {
    !matches!(c as u32,
        0..=0x1f | 0x7f..=0xa0 | 0xad | 0x600..=0x605 | 0x61c | 0x6dd | 0x70f | 0x1680 | 0x180e | 0x2000..=0x200f | 0x2028..=0x202f
        | 0x205f..=0x206f | 0x3000 | 0xe000..=0xf8ff | 0xfeff | 0xfff9..=0xfffb | 0x1d173..=0x1d17a | 0xe0000..=0x10ffff)
}

pub fn repr(text: &str) -> String {
    let quote = if text.contains('\'') && !text.contains('"') { '"' } else { '\'' };
    let mut out = String::from(quote);
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if printable(c) => out.push(c),
            c if (c as u32) < 0x100 => out.push_str(&format!("\\x{:02x}", c as u32)),
            c if (c as u32) < 0x10000 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push_str(&format!("\\U{:08x}", c as u32)),
        }
    }
    out.push(quote);
    out
}

/// `str(OSError)` for the usual cases, independent of the language of the system.
pub fn os_error(error: &std::io::Error, path: &str) -> Error {
    use std::io::ErrorKind::*;
    let (code, text) = match error.kind() {
        NotFound => (2, "No such file or directory"),
        PermissionDenied => (13, "Permission denied"),
        AlreadyExists => (17, "File exists"),
        NotADirectory => (20, "Not a directory"),
        IsADirectory => (21, "Is a directory"),
        _ => return Error(format!("{}: {}", error, repr(path))),
    };
    Error(format!("[Errno {}] {}: {}", code, text, repr(path)))
}

pub fn read_bytes(path: impl AsRef<Path>) -> Result<Vec<u8>> {
    let path = path.as_ref();
    std::fs::read(path).map_err(|e| os_error(&e, &display(path)))
}

/// Decode strictly, with the message of Python's `UnicodeDecodeError`.
pub fn decode(data: &[u8]) -> Result<String> {
    std::str::from_utf8(data).map(String::from).map_err(|e| {
        let at = e.valid_up_to();
        let start = data[at];
        let reason = match e.error_len() {
            None => "unexpected end of data",
            Some(_) if !(0xc2..=0xf4).contains(&start) => "invalid start byte",
            Some(_) => "invalid continuation byte",
        };
        let width = e.error_len().unwrap_or(data.len() - at);
        if width > 1 {
            Error(format!("'utf-8' codec can't decode bytes in position {}-{}: {}", at, at + width - 1, reason))
        } else {
            Error(format!("'utf-8' codec can't decode byte 0x{:02x} in position {}: {}", start, at, reason))
        }
    })
}

/// `Path.read_text(encoding="utf-8")`: strict decoding and universal newlines.
pub fn read_text(path: impl AsRef<Path>) -> Result<String> {
    Ok(newlines(decode(&read_bytes(path)?)?))
}
pub fn newlines(text: String) -> String {
    if text.contains('\r') {
        text.replace("\r\n", "\n").replace('\r', "\n")
    } else {
        text
    }
}

/// Write UTF-8 text. Lines always end in LF, on every system.
pub fn write_text(path: impl AsRef<Path>, text: &str) -> Result<()> {
    let path = path.as_ref();
    std::fs::write(path, text).map_err(|e| os_error(&e, &display(path)))
}
pub fn make_parent(path: impl AsRef<Path>) -> Result<()> {
    match path.as_ref().parent() {
        Some(parent) if !parent.as_os_str().is_empty() => make_dirs(parent),
        _ => Ok(()),
    }
}
pub fn make_dirs(path: impl AsRef<Path>) -> Result<()> {
    let path = path.as_ref();
    std::fs::create_dir_all(path).map_err(|e| os_error(&e, &display(path)))
}

pub fn display(path: impl AsRef<Path>) -> String {
    path.as_ref().to_string_lossy().into_owned()
}
/// `str(Path(text))`: native separators, without empty or `.` components.
pub fn path_str(text: &str) -> String {
    let path: PathBuf = Path::new(text).components().filter(|c| *c != Component::CurDir).collect();
    let shown = display(path);
    let shown = if cfg!(windows) { shown.replace('/', "\\") } else { shown };
    if shown.is_empty() { ".".into() } else { shown }
}
/// The path with forward slashes.
pub fn posix(path: impl AsRef<Path>) -> String {
    let text = display(path);
    if cfg!(windows) { text.replace('\\', "/") } else { text }
}

/// `Path.resolve()`: absolute, with links followed; the last parts need not exist.
pub fn resolve(path: impl AsRef<Path>) -> PathBuf {
    let path = path.as_ref();
    let absolute = if cfg!(windows) && !path.as_os_str().is_empty() {
        std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
    } else {
        std::env::current_dir().unwrap_or_default().join(path)
    };
    resolve_absolute(&absolute)
}
fn resolve_absolute(path: &Path) -> PathBuf {
    if let Ok(found) = std::fs::canonicalize(path) {
        return plain(found);
    }
    let last = path.components().next_back();
    match (path.parent(), last) {
        (Some(parent), Some(Component::Normal(name))) => resolve_absolute(parent).join(name),
        (Some(parent), Some(Component::ParentDir)) => {
            let mut base = resolve_absolute(parent);
            base.pop();
            base
        }
        _ => path.to_path_buf(),
    }
}
/// Remove the `\\?\` prefix that Windows adds to canonical paths.
fn plain(path: PathBuf) -> PathBuf {
    let text = display(&path);
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{}", rest));
    }
    match text.strip_prefix(r"\\?\") {
        Some(rest) => PathBuf::from(rest),
        None => path,
    }
}
/// The resolved path as text.
pub fn resolved(path: impl AsRef<Path>) -> String {
    display(resolve(path))
}
/// `path.resolve().relative_to(root.resolve()).as_posix()`
pub fn relative_to(path: impl AsRef<Path>, root: impl AsRef<Path>) -> Option<String> {
    let inside = resolve(path).strip_prefix(resolve(root)).ok().map(posix)?;
    Some(if inside.is_empty() { ".".into() } else { inside })
}

/// `datetime.now(timezone.utc).isoformat(timespec="seconds")`
pub fn now() -> String {
    iso(chrono::Utc::now())
}
pub fn iso(time: chrono::DateTime<chrono::Utc>) -> String {
    time.format("%Y-%m-%dT%H:%M:%S+00:00").to_string()
}
/// `date.fromisoformat`: `YYYY-MM-DD`, `YYYYMMDD` and ISO weeks.
pub fn parse_date(text: &str) -> Option<chrono::NaiveDate> {
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    if !text.is_ascii() {
        return None;
    }
    let (year, rest) = (text.get(..4)?, text.get(4..)?);
    if !digits(year) {
        return None;
    }
    let year: i32 = year.parse().ok()?;
    if let Some(week) = rest.strip_prefix("-W").or_else(|| rest.strip_prefix('W')) {
        let dashed = rest.starts_with('-');
        let number = week.get(..2).filter(|s| digits(s))?.parse().ok()?;
        let day = match (&week[2..], dashed) {
            ("", _) => 1,
            (d, true) => d.strip_prefix('-').filter(|d| d.len() == 1 && digits(d))?.parse().ok()?,
            (d, false) => Some(d).filter(|d| d.len() == 1 && digits(d))?.parse().ok()?,
        };
        let weekday = chrono::Weekday::try_from(u8::checked_sub(day, 1)?).ok()?;
        return chrono::NaiveDate::from_isoywd_opt(year, number, weekday);
    }
    let (month, day) = match rest.len() {
        6 if rest.starts_with('-') && rest.as_bytes()[3] == b'-' => (&rest[1..3], &rest[4..6]),
        4 => (&rest[..2], &rest[2..]),
        _ => return None,
    };
    if !digits(month) || !digits(day) {
        return None;
    }
    chrono::NaiveDate::from_ymd_opt(year, month.parse().ok()?, day.parse().ok()?)
}

/// Whether an environment variable is set to a non-empty value.
pub fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

/// `shutil.which`
pub fn which(name: &str) -> Option<PathBuf> {
    let paths = std::env::var_os("PATH")?;
    let suffixes: Vec<String> = if cfg!(windows) {
        env("PATHEXT").unwrap_or_else(|| ".COM;.EXE;.BAT;.CMD".into()).split(';').map(String::from).collect()
    } else {
        vec![String::new()]
    };
    std::env::split_paths(&paths).flat_map(|dir| suffixes.iter().map(move |s| dir.join(format!("{}{}", name, s)))).find(|p| p.is_file())
}

/// `PurePath(text).name`
pub fn file_name(text: &str) -> String {
    match Path::new(text).components().next_back() {
        Some(Component::Normal(name)) => name.to_string_lossy().into_owned(),
        Some(Component::ParentDir) => "..".into(),
        _ => String::new(),
    }
}

/// Every file below `root` as (path relative to it, path), in the order of `os.walk` with
/// sorted names. Links to directories are not followed; `skip` names directories to leave out.
pub fn walk(root: &Path, skip: &[&str]) -> Vec<(String, PathBuf)> {
    fn visit(folder: &Path, prefix: &str, skip: &[&str], found: &mut Vec<(String, PathBuf)>) {
        let mut entries: Vec<(String, std::fs::DirEntry)> =
            std::fs::read_dir(folder).into_iter().flatten().flatten().map(|e| (display(e.file_name()), e)).collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let mut folders = Vec::new();
        for (name, entry) in entries {
            let kind = entry.file_type();
            let relative = format!("{}{}", prefix, name);
            if kind.as_ref().is_ok_and(|k| k.is_dir()) {
                if !skip.contains(&name.as_str()) {
                    folders.push((relative, entry.path()));
                }
            } else if !(kind.is_ok_and(|k| k.is_symlink()) && entry.path().is_dir()) {
                found.push((relative, entry.path()));
            }
        }
        for (relative, path) in folders {
            visit(&path, &format!("{}/", relative), skip, found);
        }
    }
    let mut found = Vec::new();
    visit(root, "", skip, &mut found);
    found
}

/// Random bytes from the operating system.
pub fn random<const N: usize>() -> Result<[u8; N]> {
    let mut data = [0; N];
    getrandom::fill(&mut data).map_err(|e| format!("No random numbers available: {}", e))?;
    Ok(data)
}

/// Serializes the writers of a file, also between processes. A leftover lock is reported,
/// never stolen.
pub struct FileLock(PathBuf);

impl FileLock {
    pub fn new(target: &Path) -> Result<FileLock> {
        let path = PathBuf::from(format!("{}.lock", display(target)));
        let start = std::time::Instant::now();
        loop {
            match std::fs::OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(_) => return Ok(FileLock(path)),
                Err(e) if !matches!(e.kind(), std::io::ErrorKind::AlreadyExists | std::io::ErrorKind::PermissionDenied) => {
                    return Err(os_error(&e, &display(&path)))
                }
                Err(_) if start.elapsed().as_secs() >= 10 => {
                    let text = "Remove it if no other SecureFlow process is running.";
                    return Err(format!("Could not lock {}. {}", display(&path), text).into());
                }
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(20)),
            }
        }
    }
}
impl Drop for FileLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Append one line to a UTF-8 file.
pub fn append_line(path: &Path, line: &str) -> Result<()> {
    use std::io::Write;
    let open = std::fs::OpenOptions::new().append(true).create(true).open(path);
    // One write per line: a line is complete or absent.
    open.and_then(|mut file| file.write_all(format!("{}\n", line).as_bytes())).map_err(|e| os_error(&e, &display(path)))
}

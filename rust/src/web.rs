//! Local web console.
//!
//! Binds to the loopback interface only. API calls need a random token that is printed at
//! start and never served. Host and Origin checks stop DNS rebinding and cross-site requests.
//! The browser cannot choose paths: it can only run targets declared in the workspace file.

use crate::assessment::compare::compare_records;
use crate::assessment::ledger::{same, Store};
use crate::assessment::render::{export_record, FORMATS};
use crate::assessment::runner::run_assessment;
use crate::assessment::workspace::{kind_label, load_workspace};
use crate::assets::{CONSOLE_PAGE, CONSOLE_SCRIPT, CONSOLE_STYLE};
use crate::catalog::list_checks;
use crate::json::{parse, Json};
use crate::url::{parameter, split};
use crate::{err, obj, out, py, re, VERSION};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const MAX_BODY: i64 = 64 * 1024;
const MAX_HEAD: u64 = 64 * 1024;
const HEADERS: &str = "Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; \
    img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'\r\n\
    X-Content-Type-Options: nosniff\r\n\
    X-Frame-Options: DENY\r\n\
    Referrer-Policy: no-referrer\r\n\
    Cross-Origin-Resource-Policy: same-origin\r\n\
    Cache-Control: no-store\r\n";

struct Console {
    workspace: String,
    port: u16,
    read_only: bool,
    token: String,
    /// Held while an assessment runs.
    running: Mutex<()>,
}

#[derive(Default)]
struct Request {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(key, _)| key.eq_ignore_ascii_case(name)).map(|(_, value)| value.as_str())
    }
}

struct Response {
    status: u16,
    content_type: &'static str,
    body: Vec<u8>,
    disposition: Option<String>,
}

fn json(status: u16, data: &Json) -> Response {
    Response { status, content_type: "application/json; charset=utf-8", body: data.inline().into_bytes(), disposition: None }
}

/// A request that is refused. Errors of the assessment itself are answered with 400.
struct Refused(u16, String);
type Reply<T> = Result<T, Refused>;

impl From<py::Error> for Refused {
    fn from(error: py::Error) -> Refused {
        Refused(400, error.0)
    }
}
fn refuse<T>(status: u16, message: &str) -> Reply<T> {
    Err(Refused(status, message.into()))
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        413 => "Request Entity Too Large",
        431 => "Request Header Fields Too Large",
        501 => "Not Implemented",
        _ => "Internal Server Error",
    }
}

/// Read the request line, the headers and the body. The request is filled in as far as it was
/// read, so that a refusal can still name it. `None` means that the connection was closed.
fn receive(stream: &TcpStream, request: &mut Request) -> Reply<Option<()>> {
    let mut reader = BufReader::new(stream.take(MAX_HEAD));
    let mut line = || -> Reply<String> {
        let mut data = Vec::new();
        reader.read_until(b'\n', &mut data).map_err(|e| Refused(400, py::os_error(&e, "request").0))?;
        if !data.is_empty() && !data.ends_with(b"\n") {
            return refuse(431, "The request headers are too large or incomplete.");
        }
        Ok(String::from_utf8_lossy(&data).trim_end_matches(['\r', '\n']).to_string())
    };
    let first = line()?;
    if first.is_empty() {
        return Ok(None);
    }
    let words: Vec<&str> = first.split_whitespace().collect();
    let [method, target, version] = words[..] else { return refuse(400, "Malformed request line.") };
    if !version.starts_with("HTTP/1.") {
        return refuse(400, "Unsupported HTTP version.");
    }
    request.method = method.into();
    // A path with two leading slashes would be read as a host.
    request.target = if target.starts_with("//") { format!("/{}", target.trim_start_matches('/')) } else { target.into() };
    loop {
        let header = line()?;
        if header.is_empty() {
            break;
        }
        let Some((name, value)) = header.split_once(':') else { return refuse(400, "Malformed header.") };
        request.headers.push((name.into(), value.trim().into()));
    }
    let length = match request.header("Content-Length").filter(|value| !value.is_empty()) {
        None => 0,
        Some(value) => value.parse::<i64>().map_err(|_| Refused(400, "Invalid Content-Length.".into()))?,
    };
    if !(0..=MAX_BODY).contains(&length) {
        return refuse(413, "The request body is too large.");
    }
    reader.get_mut().set_limit(length as u64);
    let read = reader.take(length as u64).read_to_end(&mut request.body);
    read.map_err(|e| Refused(400, py::os_error(&e, "request").0))?;
    Ok(Some(()))
}

fn send(mut stream: &TcpStream, response: &Response) {
    let mut head = format!(
        "HTTP/1.0 {} {}\r\nServer: SecureFlow\r\nDate: {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n{}",
        response.status,
        reason(response.status),
        chrono::Utc::now().format("%a, %d %b %Y %H:%M:%S GMT"),
        response.content_type,
        response.body.len(),
        HEADERS
    );
    if let Some(value) = &response.disposition {
        head += &format!("Content-Disposition: {}\r\n", value);
    }
    let mut data = (head + "\r\n").into_bytes();
    data.extend(&response.body);
    // The browser may be gone; there is nobody left to tell.
    let _ = stream.write_all(&data).and_then(|()| stream.flush());
}

impl Console {
    fn url(&self) -> String {
        format!("http://127.0.0.1:{}/#token={}", self.port, self.token)
    }

    fn check_source(&self, request: &Request) -> Reply<()> {
        let hosts = [format!("127.0.0.1:{}", self.port), format!("localhost:{}", self.port)];
        if !hosts.contains(&request.header("Host").unwrap_or_default().to_lowercase()) {
            return refuse(403, "Unexpected Host header.");
        }
        match request.header("Origin").map(str::to_lowercase) {
            Some(origin) if !hosts.iter().any(|host| origin == format!("http://{}", host)) => {
                refuse(403, "Cross-origin requests are not allowed.")
            }
            _ => Ok(()),
        }
    }

    fn answer(&self, request: &Request) -> Reply<Response> {
        self.check_source(request)?;
        if !["GET", "POST"].contains(&request.method.as_str()) {
            return refuse(501, "Unsupported method.");
        }
        let url = split(&request.target)?;
        let page = |content_type, body: &str| Ok(Response { status: 200, content_type, body: body.into(), disposition: None });
        match (request.method.as_str(), url.path.as_str()) {
            ("GET", "/") => return page("text/html; charset=utf-8", CONSOLE_PAGE),
            ("GET", "/app.js") => return page("text/javascript; charset=utf-8", CONSOLE_SCRIPT),
            ("GET", "/app.css") => return page("text/css; charset=utf-8", CONSOLE_STYLE),
            _ => {}
        }
        if !url.path.starts_with("/api/") {
            return refuse(404, "Not found.");
        }
        if !same(request.header("X-SecureFlow-Token").unwrap_or_default().as_bytes(), self.token.as_bytes()) {
            return refuse(401, "Open the address printed by 'secureflow serve' to sign in.");
        }
        self.route(&request.method, &url.path, &url.query, &request.body)
    }

    fn route(&self, method: &str, path: &str, query: &str, body: &[u8]) -> Reply<Response> {
        let workspace = load_workspace(&self.workspace)?;
        let store = Store::new(&workspace);
        match (method, path) {
            ("GET", "/api/state") => Ok(json(200, &self.state(&store)?)),
            ("GET", "/api/checks") => Ok(json(200, &obj! {"checks" => list_checks(None).into_iter().cloned().collect::<Vec<_>>()})),
            ("GET", "/api/compare") => {
                let (Some(base), Some(head)) = (parameter(query, "base"), parameter(query, "head")) else {
                    return refuse(400, "Choose two assessments to compare.");
                };
                Ok(json(200, &compare_records(&store.load(&base)?, &store.load(&head)?)))
            }
            ("POST", "/api/assessments") => self.assess(&store, body),
            _ => {
                let found = re!(r"^/api/assessments/([A-Za-z0-9-]+)(/export)?\z").captures(path).filter(|_| method == "GET");
                let Some(found) = found else { return refuse(404, "Not found.") };
                self.record(&store, found.g(1), found.opt(2).is_some(), query)
            }
        }
    }

    fn state(&self, store: &Store) -> py::Result<Json> {
        let workspace = store.workspace;
        let mut history = store.history()?;
        history.reverse();
        let targets = workspace.targets.iter().map(|target| {
            obj! {
                "id" => &target.id,
                "kind" => target.kind.id(),
                "kind_label" => kind_label(target.kind.id()),
                "path" => &target.declared_path,
                "description" => &target.description,
                "present" => target.path.exists(),
            }
        });
        Ok(obj! {
            "version" => VERSION,
            "read_only" => self.read_only,
            "workspace" => obj! {
                "name" => &workspace.name,
                "owner" => &workspace.owner,
                "scope" => &workspace.scope,
                "evidence_ttl_days" => workspace.evidence_ttl_days,
                "profiles" => workspace.profile_names(),
                "targets" => targets.collect::<Vec<_>>(),
            },
            "history" => &history,
            "ledger_problems" => store.verify_chain()?,
            "latest" => history.first().map(|entry| view(store, entry.str_at("id"))).transpose()?,
        })
    }

    fn assess(&self, store: &Store, body: &[u8]) -> Reply<Response> {
        if self.read_only {
            return refuse(403, "This console is read-only.");
        }
        let text = if body.is_empty() { Ok("{}".to_string()) } else { py::decode(body).map_err(|e| e.0) };
        let Ok(options) = text.and_then(|text| parse(&text)) else { return refuse(400, "The request is not valid JSON.") };
        if !options.is_obj() || options.items().iter().any(|(key, _)| key != "profile") {
            return refuse(400, "Only 'profile' can be set.");
        }
        let profile = options.at("profile");
        if !profile.is_null() && !profile.is_str() {
            return refuse(400, "profile must be text.");
        }
        let _running = match self.running.try_lock() {
            Ok(guard) => guard,
            // An earlier assessment that failed does not block the next one.
            Err(std::sync::TryLockError::Poisoned(error)) => error.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return refuse(409, "An assessment is already running."),
        };
        let record = run_assessment(store.workspace, profile.as_str().filter(|name| !name.is_empty()))?;
        store.save(&record)?;
        Ok(json(201, &obj! {"id" => record.at("id")}))
    }

    fn record(&self, store: &Store, id: &str, export: bool, query: &str) -> Reply<Response> {
        let record = store.load(id).map_err(|e| Refused(404, e.0))?;
        if !export {
            return Ok(json(200, &view(store, id)?));
        }
        let format = parameter(query, "format").unwrap_or_else(|| "html".into());
        let Some((format, content_type, suffix)) = FORMATS.iter().find(|f| f.0 == format) else { return refuse(400, "Unknown format.") };
        let disposition = Some(format!("attachment; filename=\"{}.{}\"", id, suffix));
        Ok(Response { status: 200, content_type, body: export_record(&record, format)?.into_bytes(), disposition })
    }

    fn handle(&self, stream: &TcpStream) {
        let limit = Some(Duration::from_secs(15));
        let _ = stream.set_read_timeout(limit).and_then(|()| stream.set_write_timeout(limit));
        let mut request = Request::default();
        let response = catch_unwind(AssertUnwindSafe(|| match receive(stream, &mut request) {
            Ok(None) => None,
            Ok(Some(())) => Some(self.answer(&request)),
            Err(refused) => Some(Err(refused)),
        }));
        let response = match response {
            Ok(None) => return,
            Ok(Some(Ok(response))) => response,
            Ok(Some(Err(Refused(status, message)))) => json(status, &obj! {"error" => message}),
            Err(_) => {
                // The panic itself was already reported.
                err!("secureflow: unexpected error in {} {}", request.method, request.target);
                json(500, &obj! {"error" => "Unexpected error. Details are in the terminal that runs 'secureflow serve'."})
            }
        };
        send(stream, &response);
    }
}

fn view(store: &Store, id: &str) -> py::Result<Json> {
    Ok(obj! {"record" => store.load(id)?, "verification" => store.verify(id)?})
}

/// 32 random bytes in URL-safe base64.
fn new_token() -> py::Result<String> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut token = String::new();
    for part in py::random::<32>()?.chunks(3) {
        let bits = part.iter().fold(0, |all, byte| all << 8 | u32::from(*byte)) << (8 * (3 - part.len()));
        token.extend((0..=part.len()).map(|i| ALPHABET[(bits >> (18 - 6 * i) & 63) as usize] as char));
    }
    Ok(token)
}

fn open_browser(url: &str) {
    let mut command = if cfg!(windows) {
        let mut command = std::process::Command::new("rundll32");
        command.arg("url.dll,FileProtocolHandler");
        command
    } else {
        std::process::Command::new(if cfg!(target_os = "macos") { "open" } else { "xdg-open" })
    };
    // The address is on the terminal already, so a missing browser is not an error.
    let _ = command.arg(url).spawn();
}

pub fn serve(workspace: &str, port: i64, read_only: bool, open: bool) -> py::Result<i32> {
    load_workspace(workspace)?;
    let address = u16::try_from(port).map_err(|_| format!("port must be 0-65535, not {}", port))?;
    let listener = TcpListener::bind(("127.0.0.1", address)).map_err(|e| format!("Could not listen on port {}: {}", port, e))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let console = Arc::new(Console { workspace: workspace.into(), port, read_only, token: new_token()?, running: Mutex::new(()) });
    out!("SecureFlow console: {}", console.url());
    out!("The address contains an access token for this session. Press Ctrl+C to stop.");
    if open {
        open_browser(&console.url());
    }
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                let console = console.clone();
                let worker = std::thread::Builder::new().stack_size(16 << 20);
                if let Err(error) = worker.spawn(move || console.handle(&stream)) {
                    err!("secureflow: a request was dropped: {}", error);
                }
            }
            Err(error) if matches!(error.kind(), ErrorKind::ConnectionAborted | ErrorKind::ConnectionReset | ErrorKind::Interrupted) => {}
            Err(error) => {
                err!("secureflow: could not accept a connection: {}", error);
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

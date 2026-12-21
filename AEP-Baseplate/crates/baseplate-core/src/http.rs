//! The HTTP front of one app. The host owns the socket and hands each request to the app.
//! The app only sees requests on 127.0.0.1 at its granted port.

use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::runtime::{Header, Request, Response};
use crate::{AppRuntime, CoreError};

pub(crate) const MAX_HEAD: usize = 64 * 1024;
pub(crate) const DEFAULT_MAX_BODY: usize = 1024 * 1024;
const MAX_BODY: usize = DEFAULT_MAX_BODY;
const MAX_HEADERS: usize = 64;
/// Default bounded worker thread count for per-app HTTP listeners.
pub(crate) const DEFAULT_APP_WORKERS: usize = 16;
/// Default bounded worker thread count for the local control HTTP listener.
pub(crate) const DEFAULT_CONTROL_WORKERS: usize = 32;
/// The host answers this path itself so a supervisor can check that the app is up.
pub const HEALTH_PATH: &str = "/_baseplate/health";

struct PoolState {
    queue: VecDeque<TcpStream>,
    active: usize,
    closed: bool,
}

/// Fixed-size bounded worker pool rejecting excess connections with HTTP 503 backpressure.
pub(crate) struct WorkerPool {
    max_workers: usize,
    shared: Arc<(Mutex<PoolState>, Condvar)>,
    workers: Vec<JoinHandle<()>>,
}

impl WorkerPool {
    pub(crate) fn new(
        prefix: &str,
        max_workers: usize,
        handler: Arc<dyn Fn(TcpStream) + Send + Sync>,
    ) -> std::io::Result<Self> {
        let cap = max_workers.max(1);
        let shared = Arc::new((
            Mutex::new(PoolState {
                queue: VecDeque::with_capacity(cap),
                active: 0,
                closed: false,
            }),
            Condvar::new(),
        ));
        let mut workers = Vec::with_capacity(cap);
        for idx in 0..cap {
            let shared = Arc::clone(&shared);
            let handler = Arc::clone(&handler);
            let handle = std::thread::Builder::new()
                .name(format!("{prefix}-w{idx}"))
                .spawn(move || loop {
                    let stream = {
                        let (lock, cv) = &*shared;
                        let mut state = lock.lock().unwrap_or_else(|p| p.into_inner());
                        while state.queue.is_empty() && !state.closed {
                            state = cv.wait(state).unwrap_or_else(|p| p.into_inner());
                        }
                        match state.queue.pop_front() {
                            Some(s) => {
                                state.active += 1;
                                s
                            }
                            None => return,
                        }
                    };
                    handler(stream);
                    let (lock, cv) = &*shared;
                    let mut state = lock.lock().unwrap_or_else(|p| p.into_inner());
                    state.active = state.active.saturating_sub(1);
                    if state.closed && state.active == 0 {
                        cv.notify_all();
                    }
                })?;
            workers.push(handle);
        }
        Ok(Self {
            max_workers: cap,
            shared,
            workers,
        })
    }

    pub(crate) fn try_submit(&self, stream: TcpStream) -> Result<(), TcpStream> {
        let (lock, cv) = &*self.shared;
        let mut state = lock.lock().unwrap_or_else(|p| p.into_inner());
        if state.closed || state.active.saturating_add(state.queue.len()) >= self.max_workers {
            return Err(stream);
        }
        state.queue.push_back(stream);
        cv.notify_one();
        Ok(())
    }

    pub(crate) fn shutdown(mut self) {
        {
            let (lock, cv) = &*self.shared;
            let mut state = lock.lock().unwrap_or_else(|p| p.into_inner());
            state.closed = true;
            state.queue.clear();
            cv.notify_all();
        }
        for w in self.workers.drain(..) {
            let _ = w.join();
        }
    }
}

/// Immediately send an HTTP 503 backpressure reply when all worker slots are occupied.
pub(crate) fn reply_busy(mut stream: TcpStream) {
    let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
    let _ = stream.write_all(
        b"HTTP/1.1 503 Service Unavailable\r\ncontent-type: text/plain; charset=utf-8\r\ncontent-length: 11\r\nconnection: close\r\n\r\nserver busy",
    );
    let _ = stream.flush();
    // Half-close write side and briefly drain unread request bytes so Windows Winsock
    // delivers the 503 with a clean FIN rather than an abortive RST on socket drop.
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
    let mut drain = [0u8; 1024];
    for _ in 0..4 {
        match stream.read(&mut drain) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
}

/// A running HTTP front. Dropping it does not stop it; call [`ServeHandle::stop`].
pub struct ServeHandle {
    addr: SocketAddr,
    app: Arc<AppRuntime>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl ServeHandle {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub(crate) fn runtime(&self) -> Arc<AppRuntime> {
        self.app.clone()
    }

    pub fn stop(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }

    /// Block until the front stops.
    pub fn wait(mut self) {
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Serve an app on `127.0.0.1:<port>`. Port 0 picks a free port, for tests. The port must be
/// the granted port of the app unless it is 0.
pub fn serve(app: AppRuntime, port: u16) -> Result<ServeHandle, CoreError> {
    serve_with_max_workers(app, port, DEFAULT_APP_WORKERS)
}

/// Serve an app on `127.0.0.1:<port>` with an explicit bounded worker thread pool size.
pub fn serve_with_max_workers(
    app: AppRuntime,
    port: u16,
    max_workers: usize,
) -> Result<ServeHandle, CoreError> {
    if port != 0 && app.grants().port != Some(port) {
        return Err(CoreError::AccessNotGranted(vec![
            baseplate_caps::AccessItem::Port(port),
        ]));
    }
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    let addr = listener.local_addr()?;
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let app = Arc::new(app);
    let name = app.manifest().name.clone();
    app.home().log(
        &name,
        &format!("serving on {addr}, cache hit: {}", app.cache_hit()),
    );
    let handle_app = app.clone();
    let worker_app = app.clone();
    let pool = WorkerPool::new(
        &format!("bp-{name}"),
        max_workers,
        Arc::new(move |stream| connection(&worker_app, stream)),
    )?;
    let thread = std::thread::Builder::new()
        .name(format!("baseplate-{name}"))
        .spawn(move || {
            while !flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if flag.load(Ordering::SeqCst) {
                            drop(stream);
                            break;
                        }
                        if let Err(busy) = pool.try_submit(stream) {
                            reply_busy(busy);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        if flag.load(Ordering::SeqCst) {
                            break;
                        }
                        std::thread::yield_now();
                    }
                }
            }
            pool.shutdown();
            app.home().log(&app.manifest().name, "stopped");
        })?;
    Ok(ServeHandle {
        addr,
        app: handle_app,
        stop,
        thread: Some(thread),
    })
}

fn connection(app: &AppRuntime, stream: TcpStream) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let name = &app.manifest().name;
    let response = match read_request(&stream) {
        Ok(request) if request.path == HEALTH_PATH => plain(200, "ok"),
        Ok(request) => {
            let line = format!("{} {}", request.method, request.path);
            match app.handle(&request) {
                Ok(response) => {
                    app.home().log(name, &format!("{line} {}", response.status));
                    response
                }
                Err(e) => {
                    app.home().log(name, &format!("{line} 500 {e}"));
                    plain(500, "the app failed to answer")
                }
            }
        }
        Err((status, reason)) => plain(status, reason),
    };
    let _ = write_response(stream, &response);
}

pub(crate) fn plain(status: u16, body: &str) -> Response {
    Response {
        status,
        headers: vec![Header {
            name: "content-type".into(),
            value: "text/plain; charset=utf-8".into(),
        }],
        body: body.as_bytes().to_vec(),
    }
}

pub(crate) fn read_request(stream: &TcpStream) -> Result<Request, (u16, &'static str)> {
    read_request_with_limit(stream, |_, _| MAX_BODY)
}

#[allow(dead_code)]
pub(crate) fn read_request_limited(
    stream: &TcpStream,
    max_body: usize,
) -> Result<Request, &'static str> {
    read_request_with_limit(stream, |_, _| max_body).map_err(|(_, msg)| msg)
}

fn read_bounded_head_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    raw: &mut Vec<u8>,
    out: &mut String,
) -> Result<usize, (u16, &'static str)> {
    out.clear();
    raw.clear();
    let mut total = 0usize;
    loop {
        let avail = reader.fill_buf().map_err(|_| (400, "bad header"))?;
        if avail.is_empty() {
            break;
        }
        let (chunk, found_nl, consume_len) = match avail.iter().position(|&b| b == b'\n') {
            Some(nl) => (&avail[..=nl], true, nl + 1),
            None => (avail, false, avail.len()),
        };
        total = total.saturating_add(chunk.len());
        if total > max_bytes {
            return Err((431, "headers too large"));
        }
        raw.extend_from_slice(chunk);
        reader.consume(consume_len);
        if found_nl {
            break;
        }
    }
    let text = std::str::from_utf8(raw).map_err(|_| (400, "bad header"))?;
    out.push_str(text);
    Ok(total)
}

pub(crate) fn read_request_with_limit<F: FnOnce(&str, &str) -> usize>(
    stream: &TcpStream,
    route_limit: F,
) -> Result<Request, (u16, &'static str)> {
    let mut reader = BufReader::new(stream);
    let mut head = 0usize;
    let mut raw = Vec::new();
    let mut line = String::new();
    let req_n = read_bounded_head_line(&mut reader, MAX_HEAD, &mut raw, &mut line)?;
    if req_n == 0 {
        return Err((400, "bad request line"));
    }
    head += req_n;
    let mut parts = line.trim_end_matches(['\r', '\n']).split(' ');
    let method = parts
        .next()
        .filter(|m| !m.is_empty())
        .ok_or((400, "bad request line"))?
        .to_string();
    let path = parts
        .next()
        .filter(|p| p.starts_with('/'))
        .ok_or((400, "bad request line"))?
        .to_string();
    let _version = parts
        .next()
        .filter(|v| v.starts_with("HTTP/"))
        .ok_or((400, "bad request line"))?;
    if parts.next().is_some() {
        return Err((400, "bad request line"));
    }
    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    loop {
        let remaining = MAX_HEAD.saturating_sub(head);
        if remaining == 0 {
            return Err((431, "headers too large"));
        }
        let n = read_bounded_head_line(&mut reader, remaining, &mut raw, &mut line)?;
        head += n;
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if n == 0 || trimmed.is_empty() {
            break;
        }
        if headers.len() >= MAX_HEADERS {
            return Err((431, "too many headers"));
        }
        let (name, value) = trimmed.split_once(':').ok_or((400, "bad header"))?;
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim().to_string();
        if name == "content-length" {
            if content_length.is_some() {
                return Err((400, "duplicate content-length"));
            }
            if !value.bytes().all(|b| b.is_ascii_digit()) || value.is_empty() {
                return Err((400, "bad content-length"));
            }
            let parsed: usize = value.parse().map_err(|_| (400, "bad content-length"))?;
            content_length = Some(parsed);
        }
        if name == "transfer-encoding" {
            return Err((400, "chunked bodies are not supported"));
        }
        headers.push(Header { name, value });
    }
    let length = content_length.unwrap_or(0);
    let max_body = route_limit(&method, &path);
    if length > max_body {
        return Err((413, "body too large"));
    }
    let mut body = Vec::with_capacity(length.min(64 * 1024));
    reader
        .take(length as u64)
        .read_to_end(&mut body)
        .map_err(|_| (400, "body shorter than content-length"))?;
    if body.len() != length {
        return Err((400, "body shorter than content-length"));
    }
    Ok(Request {
        method,
        path,
        headers,
        body,
    })
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

pub(crate) fn write_response(mut stream: TcpStream, response: &Response) -> std::io::Result<()> {
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let mut out = format!(
        "HTTP/1.1 {} {}\r\n",
        response.status,
        reason(response.status)
    );
    for header in &response.headers {
        let lower = header.name.to_ascii_lowercase();
        let clean = |s: &str| !s.contains('\r') && !s.contains('\n');
        if lower == "content-length"
            || lower == "connection"
            || !clean(&header.name)
            || !clean(&header.value)
        {
            continue;
        }
        out.push_str(&format!("{}: {}\r\n", header.name, header.value));
    }
    out.push_str(&format!(
        "content-length: {}\r\nconnection: close\r\n\r\n",
        response.body.len()
    ));
    stream.write_all(out.as_bytes())?;
    stream.write_all(&response.body)?;
    stream.flush()?;
    if matches!(response.status, 400 | 413 | 431) {
        // RFC 9112 §9.6 bounded lingering close so clients receive early error replies instead of RST.
        let _ = stream.shutdown(std::net::Shutdown::Write);
        let _ = stream.set_read_timeout(Some(Duration::from_millis(100)));
        let mut scratch = [0u8; 8192];
        let mut drained = 0usize;
        while drained < 2 * 1024 * 1024 {
            match stream.read(&mut scratch) {
                Ok(0) | Err(_) => break,
                Ok(n) => drained += n,
            }
        }
    }
    Ok(())
}

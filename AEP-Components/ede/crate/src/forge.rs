//! Forges of the public EDE.
//!
//! The operator folder picks the forge, never the agent. Two forges ship:
//!
//! - GitHub clones <github_url>/<owner>/<repo>.git. Promote pushes the one landing
//!   commit to the branch aep-ede/<draft> and opens a pull request against the base
//!   branch, so the required checks of the repository decide the merge.
//! - Plain git clones <git_remote>/<owner>/<repo>.git. Promote pushes the landing commit
//!   to aep-ede/<draft>, or to the base branch itself with git_direct: on.
//!
//! The GitHub token lives in github-token of the operator folder (mode 0600, owner the
//! EDE user). aep-ede reads it into memory and never passes it into child git environments,
//! command lines or files. For HTTP/HTTPS remotes, an in-process loopback proxy injects
//! the Authorization header inside aep-ede's own memory and shuts down when the git call ends.

use crate::ident::Repo;
use crate::operator::{ForgeKind, Operator};
use base64::Engine;
use serde::Deserialize;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;

/// A scoped git session holding the remote URL and environment for one git command.
/// Dropping the session shuts down any in-process loopback authentication proxy.
pub struct GitSession {
    pub url: String,
    pub env: Vec<(String, String)>,
    stop: Option<Arc<AtomicBool>>,
    addr: Option<SocketAddr>,
    thread: Option<JoinHandle<()>>,
}

impl GitSession {
    pub fn direct(url: String, env: Vec<(String, String)>) -> Self {
        Self {
            url,
            env,
            stop: None,
            addr: None,
            thread: None,
        }
    }
}

impl Drop for GitSession {
    fn drop(&mut self) {
        if let Some(stop) = &self.stop {
            stop.store(true, Ordering::SeqCst);
        }
        if let Some(addr) = self.addr {
            let _ = TcpStream::connect(addr);
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

pub trait Forge {
    fn name(&self) -> &'static str;
    /// The URL a draft clones from and lands to.
    fn url(&self, repo: &Repo) -> String;
    /// Environment of the git process that reaches the forge (never contains tokens).
    fn git_env(&self) -> Vec<(String, String)>;
    /// Scoped session for one git command. Keeps credentials inside aep-ede memory.
    fn git_session(&self, repo: &Repo) -> Result<GitSession, String> {
        Ok(GitSession::direct(self.url(repo), self.git_env()))
    }
    /// The branch the landing commit goes to.
    fn target(&self, base_branch: &str, draft: &str) -> String;
    /// Whether the forge can land at all, checked before anything is pushed.
    fn ready(&self) -> Result<(), String> {
        Ok(())
    }
    /// The step after the push: a pull request or nothing. Returns what landed.
    fn after_push(
        &self,
        repo: &Repo,
        base_branch: &str,
        branch: &str,
        message: &str,
    ) -> Result<String, String>;
}

pub struct GitForge {
    pub remote_base: String,
    pub direct: bool,
}

impl Forge for GitForge {
    fn name(&self) -> &'static str {
        "git"
    }
    fn url(&self, repo: &Repo) -> String {
        format!(
            "{}/{}.git",
            self.remote_base.trim_end_matches('/'),
            repo.full()
        )
    }
    fn git_env(&self) -> Vec<(String, String)> {
        Vec::new()
    }
    fn target(&self, base_branch: &str, draft: &str) -> String {
        if self.direct {
            base_branch.to_string()
        } else {
            format!("aep-ede/{}", draft)
        }
    }
    fn after_push(
        &self,
        _repo: &Repo,
        _base: &str,
        branch: &str,
        _message: &str,
    ) -> Result<String, String> {
        Ok(format!("branch {}", branch))
    }
}

pub struct GitHubForge {
    pub web: String,
    pub api: String,
    proxy: Option<String>,
    token: String,
}

#[derive(Deserialize)]
struct PullAnswer {
    html_url: String,
}

#[derive(serde::Serialize)]
struct PullRequest<'a> {
    title: &'a str,
    head: &'a str,
    base: &'a str,
    body: &'a str,
}

impl GitHubForge {
    pub fn new(web: &str, api: &str, token: String, proxy: Option<String>) -> Self {
        GitHubForge {
            web: web.to_string(),
            api: api.to_string(),
            proxy,
            token,
        }
    }
}

impl Forge for GitHubForge {
    fn name(&self) -> &'static str {
        "github"
    }
    fn url(&self, repo: &Repo) -> String {
        format!("{}/{}.git", self.web.trim_end_matches('/'), repo.full())
    }
    fn git_env(&self) -> Vec<(String, String)> {
        let mut env = Vec::new();
        if let Some(p) = &self.proxy {
            env.push(("HTTPS_PROXY".into(), p.clone()));
        }
        // Credentials never enter child git process environments or argv.
        env
    }
    fn git_session(&self, repo: &Repo) -> Result<GitSession, String> {
        let canonical = self.url(repo);
        if self.token.is_empty()
            || (!self.web.starts_with("http://") && !self.web.starts_with("https://"))
        {
            return Ok(GitSession::direct(canonical, self.git_env()));
        }
        let listener =
            TcpListener::bind("127.0.0.1:0").map_err(|e| format!("forge proxy bind: {}", e))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("forge proxy addr: {}", e))?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let upstream_base = self.web.trim_end_matches('/').to_string();
        let basic = base64::engine::general_purpose::STANDARD
            .encode(format!("x-access-token:{}", self.token));
        let auth_header = format!("Basic {}", basic);
        let proxy_cfg = self.proxy.clone();
        let handle = std::thread::spawn(move || {
            let mut builder = reqwest::blocking::Client::builder()
                .timeout(std::time::Duration::from_secs(120))
                .user_agent("aep-ede")
                .no_proxy();
            if let Some(p) = &proxy_cfg {
                if let Ok(pr) = reqwest::Proxy::all(p) {
                    builder = builder.proxy(pr);
                }
            }
            let Ok(client) = builder.build() else {
                return;
            };
            while !stop_bg.load(Ordering::SeqCst) {
                let Ok((stream, _)) = listener.accept() else {
                    break;
                };
                if stop_bg.load(Ordering::SeqCst) {
                    break;
                }
                let _ = handle_git_http_proxy(stream, &client, &upstream_base, &auth_header);
            }
        });
        Ok(GitSession {
            url: format!("http://127.0.0.1:{}/{}.git", addr.port(), repo.full()),
            env: Vec::new(),
            stop: Some(stop),
            addr: Some(addr),
            thread: Some(handle),
        })
    }
    fn ready(&self) -> Result<(), String> {
        if self.token.is_empty() {
            return Err("the operator folder holds no github-token: a pull request needs a token with contents and pull request write access".into());
        }
        Ok(())
    }
    fn target(&self, _base_branch: &str, draft: &str) -> String {
        format!("aep-ede/{}", draft)
    }
    fn after_push(
        &self,
        repo: &Repo,
        base_branch: &str,
        branch: &str,
        message: &str,
    ) -> Result<String, String> {
        if self.token.is_empty() {
            return Err("the operator folder holds no github-token: a pull request needs a token with contents and pull request write access".into());
        }
        let mut lines = message.lines();
        let title = lines.next().unwrap_or("aep-ede promote").trim().to_string();
        let body = lines.collect::<Vec<_>>().join("\n");
        let request = PullRequest {
            title: &title,
            head: branch,
            base: base_branch,
            body: body.trim(),
        };
        let url = format!(
            "{}/repos/{}/{}/pulls",
            self.api.trim_end_matches('/'),
            repo.owner,
            repo.name
        );
        // The proxy of the request comes from the operator folder; a proxy variable of the
        // agent environment is never read.
        let mut builder = reqwest::blocking::Client::builder()
            .timeout(std::time::Duration::from_secs(60))
            .user_agent("aep-ede")
            .no_proxy();
        if let Some(p) = &self.proxy {
            builder = builder.proxy(
                reqwest::Proxy::all(p)
                    .map_err(|e| format!("https_proxy of the operator: {}", e))?,
            );
        }
        let client = builder.build().map_err(|e| e.to_string())?;
        let answer = client
            .post(&url)
            .header("Authorization", format!("Bearer {}", self.token))
            .header("Accept", "application/vnd.github+json")
            .json(&request)
            .send()
            .map_err(|e| format!("the pull request was not sent: {}", e.without_url()))?;
        let status = answer.status().as_u16();
        let text = answer.text().unwrap_or_default();
        if status != 201 {
            return Err(format!(
                "the pull request was refused with HTTP {}: {}",
                status,
                text.chars().take(200).collect::<String>()
            ));
        }
        let parsed: PullAnswer = serde_json::from_str(&text)
            .map_err(|e| format!("the answer of the pull request does not parse: {}", e))?;
        Ok(format!("pull request {}", parsed.html_url))
    }
}

fn read_chunked_body<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line).map_err(|e| e.to_string())? == 0 {
            break;
        }
        let size_str = line.trim().split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_str, 16).map_err(|e| e.to_string())?;
        if size == 0 {
            loop {
                line.clear();
                let n = reader.read_line(&mut line).map_err(|e| e.to_string())?;
                if n == 0 || line == "\r\n" || line == "\n" {
                    break;
                }
            }
            break;
        }
        let mut chunk = vec![0u8; size];
        reader.read_exact(&mut chunk).map_err(|e| e.to_string())?;
        out.extend_from_slice(&chunk);
        line.clear();
        let _ = reader.read_line(&mut line);
    }
    Ok(out)
}

fn handle_git_http_proxy(
    stream: TcpStream,
    client: &reqwest::blocking::Client,
    upstream_base: &str,
    auth_header: &str,
) -> Result<(), String> {
    let mut writer = stream.try_clone().map_err(|e| e.to_string())?;
    let mut reader = BufReader::new(stream);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).map_err(|e| e.to_string())? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return Ok(());
    }
    let method = parts[0];
    let target = parts[1];
    if !target.starts_with('/') {
        let _ = writer.write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
        return Ok(());
    }
    let mut content_length: usize = 0;
    let mut chunked = false;
    let mut forward_headers: Vec<(String, String)> = Vec::new();
    loop {
        let mut hline = String::new();
        if reader.read_line(&mut hline).map_err(|e| e.to_string())? == 0 {
            break;
        }
        let trimmed = hline.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if kl == "content-length" {
                content_length = val.parse::<usize>().unwrap_or(0);
            } else if kl == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            } else if matches!(
                kl.as_str(),
                "content-type" | "accept" | "accept-encoding" | "git-protocol" | "content-encoding"
            ) {
                forward_headers.push((k.trim().to_string(), val.to_string()));
            }
        }
    }
    let body = if chunked {
        read_chunked_body(&mut reader)?
    } else if content_length > 0 {
        let mut buf = vec![0u8; content_length];
        reader.read_exact(&mut buf).map_err(|e| e.to_string())?;
        buf
    } else {
        Vec::new()
    };
    let req_method = reqwest::Method::from_bytes(method.as_bytes()).map_err(|e| e.to_string())?;
    let upstream_url = format!("{}{}", upstream_base, target);
    let mut req = client
        .request(req_method, &upstream_url)
        .header("Authorization", auth_header);
    for (k, v) in forward_headers {
        req = req.header(&k, &v);
    }
    if !body.is_empty() {
        req = req.body(body);
    }
    let resp = match req.send() {
        Ok(r) => r,
        Err(_) => {
            let _ = writer.write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n");
            return Ok(());
        }
    };
    let status = resp.status();
    let ct = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let resp_bytes = resp.bytes().map_err(|e| e.to_string())?;
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        status.as_u16(),
        status.canonical_reason().unwrap_or("OK"),
        resp_bytes.len()
    );
    if let Some(ct_val) = ct {
        head.push_str(&format!("Content-Type: {}\r\n", ct_val));
    }
    head.push_str("\r\n");
    writer
        .write_all(head.as_bytes())
        .map_err(|e| e.to_string())?;
    writer.write_all(&resp_bytes).map_err(|e| e.to_string())?;
    let _ = writer.flush();
    Ok(())
}

/// The forge of the operator.
pub fn of(op: &Operator) -> Box<dyn Forge> {
    match op.forge {
        ForgeKind::Git => Box::new(GitForge {
            remote_base: op.git_remote.clone(),
            direct: op.git_direct,
        }),
        ForgeKind::GitHub => {
            let token = {
                let _r = crate::privilege::raise();
                fs::read_to_string(op.token_path())
                    .map(|t| t.trim().to_string())
                    .unwrap_or_default()
            };
            Box::new(GitHubForge::new(
                &op.github_url,
                &op.github_api,
                token,
                op.https_proxy.clone(),
            ))
        }
    }
}

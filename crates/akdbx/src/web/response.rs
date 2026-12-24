//! The answers of the page server.

use super::portal;
use super::request::Request;
use crate::page_html::escape;
use std::io::{self, Write};
use zeroize::Zeroizing;

/// One answer. Its body can hold a page's token or a password, so it has no `Debug`.
pub struct Response {
    pub(crate) status: u16,
    reason: Option<String>,
    /// The headers of the page, or only `extra` for an answer that is no page.
    page: Option<(String, bool)>,
    extra: Vec<(&'static str, String)>,
    pub(crate) body: Zeroizing<Vec<u8>>,
    /// An error of the protocol has no body for `HEAD`.
    is_error: bool,
}

pub const HTML: &str = "text/html; charset=utf-8";
pub const JSON: &str = "application/json";

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        429 => "Too Many Requests",
        503 => "Service Unavailable",
        _ => "",
    }
}

impl Response {
    pub fn new(status: u16, content_type: &str, body: impl Into<Vec<u8>>) -> Self {
        Response {
            status,
            reason: None,
            page: Some((content_type.to_owned(), false)),
            extra: Vec::new(),
            body: Zeroizing::new(body.into()),
            is_error: false,
        }
    }

    pub fn html(status: u16, page: String) -> Self {
        Response::new(status, HTML, page)
    }

    /// A page that does not name the broker.
    pub fn page(status: u16, title: &str, body: &str) -> Self {
        Response::html(status, portal::render(title, body, None))
    }

    /// A page that may load the scripts of the QR import and show the chosen images.
    pub(crate) fn for_import(mut self) -> Self {
        if let Some((_, import)) = &mut self.page {
            *import = true;
        }
        self
    }

    pub fn with_header(mut self, name: &'static str, value: &str) -> Self {
        self.extra.push((name, value.to_owned()));
        self
    }

    /// An answer with only these headers.
    pub(crate) fn empty(status: u16, headers: &[(&'static str, &str)]) -> Self {
        let extra = headers.iter().map(|(name, value)| (*name, (*value).to_owned())).collect();
        Response { status, reason: None, page: None, extra, body: Zeroizing::default(), is_error: false }
    }

    /// The answer to a request that the server cannot serve.
    pub(crate) fn error(status: u16, reason: &str, explanation: &str) -> Self {
        let text = |text: &str| text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
        let body: Zeroizing<Vec<u8>> = include_str!("../../assets/site_access_error.html")
            .replace("{code}", &status.to_string())
            .replace("{explain}", &text(explanation))
            .replace("{message}", &text(reason))
            .into_bytes()
            .into();
        let length = body.len().to_string();
        let headers = [
            ("Connection", "close"),
            ("Content-Type", "text/html;charset=utf-8"),
            ("Content-Length", &length),
        ];
        let reason = Some(reason.to_owned());
        Response { reason, body, is_error: true, ..Response::empty(status, &headers) }
    }

    pub(crate) fn content_type(&self) -> &str {
        self.page.as_ref().map_or("", |(content_type, _)| content_type)
    }

    fn head(&self) -> String {
        let reason = self.reason.as_deref().unwrap_or_else(|| reason(self.status));
        let mut head = format!("HTTP/1.0 {} {reason}\r\nServer: akdbx \r\n", self.status);
        let mut add = |name: &str, value: &str| {
            for part in [name, ": ", value, "\r\n"] {
                head.push_str(part);
            }
        };
        add("Date", &chrono::Utc::now().format("%a, %d %b %Y %H:%M:%S GMT").to_string());
        if let Some((content_type, import)) = &self.page {
            add("Content-Type", content_type);
            add("Content-Length", &self.body.len().to_string());
            add("Cache-Control", "no-store");
            add("Content-Security-Policy", &portal::content_security_policy(*import));
            add("X-Content-Type-Options", "nosniff");
            // Under `no-referrer` a browser sends `Origin: null` with a form, which the checks of the origin
            // refuse. Other origins still get no referrer, so the token stays here.
            add("Referrer-Policy", "same-origin");
        }
        for (name, value) in &self.extra {
            add(name, value);
        }
        head.push_str("\r\n");
        head
    }

    /// Write the answer to a request. A client that went away needs none.
    pub(crate) fn send(&self, request: &Request, stream: &mut dyn Write) {
        let _ = self.write(&request.method, request.bare, stream);
    }

    /// `bare`: the client knows no headers.
    pub(crate) fn write(&self, method: &str, bare: bool, stream: &mut dyn Write) -> io::Result<()> {
        let mut data = Zeroizing::new(Vec::with_capacity(self.body.len() + 1024));
        if !bare {
            // The reason can hold characters of the request, one byte each.
            data.extend(self.head().chars().map(|c| u8::try_from(c).unwrap_or(b'?')));
        }
        if !(self.is_error && method == "HEAD") {
            data.extend_from_slice(&self.body);
        }
        stream.write_all(&data)?;
        stream.flush()
    }
}

/// The final state of a page's request, for the page's script and for people.
pub(crate) fn outcome(state: &str, lines: &[String], alert: bool) -> String {
    let role = if alert { "alert" } else { "status" };
    let lines: String = lines.iter().map(|line| format!("<p>{}</p>", escape(line))).collect();
    format!(r#"<div id="save-result" data-save-result="{}" role="{role}">{lines}</div>"#, escape(state))
}

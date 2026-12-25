//! The part of the Cloudflare DNS API that ACME DNS-01 TXT records need.

use crate::https::{Client, Request};
use chrono::DateTime;
use serde_json::{Value, json};
use std::time::Duration;
use zeroize::Zeroizing;

/// The most pages that are read of a list of TXT records.
const MAX_LIST_PAGES: u32 = 50;
const TIMEOUT: Duration = Duration::from_secs(30);

pub struct TxtRecord {
    pub id: String,
    pub name: String,
    pub content: String,
    pub comment: String,
    /// Seconds since 1970.
    pub created: Option<f64>,
}

/// Why a call failed. The text never has the token.
type Fault = String;

pub struct Cloudflare {
    http: Result<Client, String>,
    /// The address of the zone's records.
    records: String,
    authorization: Zeroizing<String>,
}

/// The error codes in an answer.
fn codes(answer: &Value) -> String {
    let errors = answer["errors"].as_array().into_iter().flatten();
    let codes: Vec<String> = errors.map(|error| error["code"].to_string()).collect();
    codes.join(",")
}

/// A value for the query of an address.
fn quoted(text: &str) -> String {
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte);
    text.bytes()
        .map(|byte| if plain(byte) { char::from(byte).into() } else { format!("%{byte:02X}") })
        .collect()
}

impl Cloudflare {
    pub fn new(http: Result<Client, String>, api: &str, token: &str, zone: &str) -> Self {
        Cloudflare {
            http,
            records: format!("{api}/zones/{zone}/dns_records"),
            authorization: Zeroizing::new(format!("Bearer {token}")),
        }
    }

    /// The HTTP status and the answer.
    async fn call(
        &self,
        method: &'static str,
        path: &str,
        body: Option<Value>,
    ) -> Result<(u16, Value), Fault> {
        let http = self.http.as_ref().map_err(|error| format!("Cloudflare API {method} failed: {error}"))?;
        let headers = [
            ("Authorization", self.authorization.as_str()),
            ("Content-Type", "application/json"),
            ("User-Agent", "akdbx-relay"),
        ];
        let url = format!("{}{path}", self.records);
        let body = body.map(|body| body.to_string().into_bytes());
        let request = Request { method, url: &url, headers: &headers, body, timeout: TIMEOUT };
        let reply =
            http.send(request).await.map_err(|fault| format!("Cloudflare API {method} failed: {fault}"))?;
        let answer = serde_json::from_slice(if reply.body.is_empty() { b"{}" } else { &reply.body });
        if !(200..300).contains(&reply.status) {
            return Ok((reply.status, answer.unwrap_or_default()));
        }
        let answer: Value =
            answer.map_err(|_| format!("Cloudflare API {method} failed: the answer is not valid JSON"))?;
        if answer["success"] != true {
            let error = format!("Cloudflare API {method} was not successful {}", codes(&answer));
            return Err(error.trim_end().to_owned());
        }
        Ok((reply.status, answer))
    }

    async fn request(&self, method: &'static str, path: &str, body: Option<Value>) -> Result<Value, Fault> {
        match self.call(method, path, body).await? {
            (200..300, answer) => Ok(answer),
            (status, answer) => {
                let error = format!("Cloudflare API {method} returned HTTP {status} {}", codes(&answer));
                Err(error.trim_end().to_owned())
            }
        }
    }

    /// Create a TXT record. Gives its identifier.
    pub async fn create(&self, name: &str, content: &str, comment: &str) -> Result<String, Fault> {
        let record = json!({
            "type": "TXT", "name": name, "content": content, "ttl": 60, "proxied": false, "comment": comment,
        });
        let answer = self.request("POST", "", Some(record)).await?;
        let id = answer["result"]["id"].as_str().filter(|id| !id.is_empty()).map(str::to_owned);
        id.ok_or_else(|| "Cloudflare API returned no record id".to_owned())
    }

    /// Delete a record. A record that is already gone is no error.
    pub async fn delete(&self, record_id: &str) -> Result<(), Fault> {
        match self.request("DELETE", &format!("/{record_id}"), None).await {
            Err(error) if error.contains("HTTP 404") => Ok(()),
            other => other.map(drop),
        }
    }

    /// The TXT records of the zone, or only those with this name.
    pub async fn list(&self, name: Option<&str>) -> Result<Vec<TxtRecord>, Fault> {
        let name = name.map(|name| format!("&name={}", quoted(name))).unwrap_or_default();
        let mut records = Vec::new();
        for page in 1..=MAX_LIST_PAGES {
            let answer =
                self.request("GET", &format!("?type=TXT&per_page=100&page={page}{name}"), None).await?;
            for record in answer["result"].as_array().into_iter().flatten() {
                let text = |key: &str| record[key].as_str().unwrap_or("").to_owned();
                if !record["id"].is_string() {
                    continue;
                }
                let created = DateTime::parse_from_rfc3339(&text("created_on")).ok();
                records.push(TxtRecord {
                    id: text("id"),
                    name: text("name"),
                    content: text("content"),
                    comment: text("comment"),
                    created: created.map(|time| time.timestamp_millis() as f64 / 1000.0),
                });
            }
            let pages = answer["result_info"]["total_pages"].as_i64();
            if pages.is_none_or(|pages| i64::from(page) >= pages) {
                break;
            }
        }
        Ok(records)
    }
}

/*
 * Copyright 2026 University Library Basel
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

//! HTTP client action ([`ActionSiegfried`]) for Siegfried running as `sf -serve`.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::action::{Action, ActionCapability};
use crate::actions::parse_duration;
use crate::config::{ConfigSiegfried, TypeSubtype, NAME_SIEGFRIED};
use crate::error::{IndexerError, Result};
use crate::result::ResultV2;

const DEFAULT_SIEGFRIED_ADDRESS: &str = "http://localhost:5138";
const DEFAULT_SIEGFRIED_TIMEOUT: Duration = Duration::from_secs(30);

/// Client action for Siegfried running in HTTP server mode (`sf -serve`).
///
/// Mirrors `ActionTika`'s server-client architecture:
/// - `do_file` sends `GET {address}/identify/{percent_encoded_path}?format=json[&z=true][&sig=...]`
/// - `stream` sends `POST {address}/identify?format=json[&z=true][&sig=...]` as `multipart/form-data` (`file`)
pub struct ActionSiegfried {
    name: String,
    base_url: String,
    agent: ureq::Agent,
    signature: Option<String>,
    archive: bool,
    stream_size: usize,
    mime_map: BTreeMap<String, String>,
    type_map: BTreeMap<String, TypeSubtype>,
    caps: ActionCapability,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct SfResponse {
    #[serde(default)]
    files: Vec<SfFile>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct SfFile {
    #[serde(default)]
    filename: String,
    #[serde(default)]
    filesize: u64,
    #[serde(default)]
    errors: String,
    #[serde(default)]
    matches: Vec<SfMatch>,
}

/// Single format match entry returned by Siegfried's JSON API.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SfMatch {
    /// Signature namespace (for example `"pronom"`).
    #[serde(default)]
    pub ns: String,
    /// Format identifier within the namespace (for example `"fmt/1840"` or `"UNKNOWN"`).
    #[serde(default)]
    pub id: String,
    /// Human-readable format name.
    #[serde(default)]
    pub format: String,
    /// Format version string, if available.
    #[serde(default)]
    pub version: String,
    /// MIME type reported by Siegfried.
    #[serde(default)]
    pub mime: String,
    /// Optional Siegfried format class.
    #[serde(default)]
    pub class: String,
    /// Match basis description (for example `"byte match"` or `"container match"`).
    #[serde(default)]
    pub basis: String,
    /// Optional diagnostic warning emitted by Siegfried.
    #[serde(default)]
    pub warning: String,
}

impl ActionSiegfried {
    /// Creates a Siegfried HTTP client action from `[Siegfried]` configuration.
    pub fn from_config(name: impl Into<String>, cfg: &ConfigSiegfried) -> Self {
        let name = name.into();
        let name = if name.is_empty() {
            NAME_SIEGFRIED.to_string()
        } else {
            name
        };

        let raw_addr = if cfg.address.trim().is_empty() {
            DEFAULT_SIEGFRIED_ADDRESS
        } else {
            cfg.address.trim()
        };
        let base_url = normalize_base_url(raw_addr);
        let timeout = parse_duration(&cfg.timeout, DEFAULT_SIEGFRIED_TIMEOUT);
        let agent = ureq::AgentBuilder::new().timeout(timeout).build();

        let sig = cfg.signature.trim();
        let signature = if sig.is_empty() || sig.eq_ignore_ascii_case("internal") {
            None
        } else {
            Some(sig.to_string())
        };

        let mut caps = ActionCapability::FILE_HEAD | ActionCapability::STREAM;
        if cfg.online {
            caps |= ActionCapability::ALL_PROTO;
        }

        Self {
            name,
            base_url,
            agent,
            signature,
            archive: cfg.archive,
            stream_size: cfg.stream_size,
            mime_map: cfg.mime_map.clone(),
            type_map: cfg.type_map.clone(),
            caps,
        }
    }

    /// Returns the normalized base URL of the configured Siegfried server.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    fn query_string(&self) -> String {
        let mut params = vec!["format=json".to_string()];
        if self.archive {
            params.push("z=true".to_string());
        }
        if let Some(sig) = &self.signature {
            params.push(format!("sig={}", percent_encode(sig)));
        }
        params.join("&")
    }

    fn parse_response(&self, body: &str) -> Result<Option<ResultV2>> {
        let parsed: SfResponse = serde_json::from_str(body)?;
        let Some(first) = parsed.files.into_iter().next() else {
            return Ok(None);
        };

        let mut result = ResultV2::new();
        if !first.errors.is_empty() {
            result.errors.insert(self.name.clone(), first.errors);
        }

        for m in &first.matches {
            if !m.mime.is_empty() {
                result.mimetypes.push(m.mime.clone());
            }
            if !m.id.is_empty() && !m.id.eq_ignore_ascii_case("UNKNOWN") {
                result.pronoms.push(m.id.clone());
                if let Some(ts) = self.type_map.get(&m.id) {
                    result.file_type = ts.file_type.clone();
                    result.subtype = ts.subtype.clone();
                }
                if let Some(mapped_mime) = self.mime_map.get(&m.id) {
                    if !mapped_mime.is_empty() {
                        result.mimetypes.push(mapped_mime.clone());
                    }
                }
            }
        }

        result.mimetypes.sort();
        result.mimetypes.dedup();
        result.pronoms.sort();
        result.pronoms.dedup();

        if let Some(first_mime) = result.mimetypes.first() {
            result.mimetype = first_mime.clone();
        }
        if let Some(first_pronom) = result.pronoms.first() {
            result.pronom = first_pronom.clone();
        }
        result.set_metadata(&self.name, &first.matches);
        Ok(Some(result))
    }
}

impl Action for ActionSiegfried {
    fn stream(
        &self,
        content_type: &str,
        reader: &mut dyn Read,
        filename: &str,
    ) -> Result<Option<ResultV2>> {
        let mut data = Vec::new();
        if self.stream_size > 0 {
            reader
                .take(self.stream_size as u64)
                .read_to_end(&mut data)?;
        } else {
            reader.read_to_end(&mut data)?;
        }

        let boundary = make_boundary();
        let safe_filename = Path::new(filename)
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("stream.bin")
            .replace(['"', '\r', '\n'], "_");
        let part_mime = if content_type.trim().is_empty() {
            "application/octet-stream"
        } else {
            content_type.trim()
        };

        let body = build_multipart_body(&boundary, &safe_filename, part_mime, &data);
        let url = format!("{}/identify?{}", self.base_url, self.query_string());

        let resp = self
            .agent
            .post(&url)
            .set(
                "Content-Type",
                &format!("multipart/form-data; boundary={boundary}"),
            )
            .set("Accept", "application/json")
            .send_bytes(&body)
            .map_err(|e| IndexerError::ExternalTool {
                tool: self.name.clone(),
                message: format!("POST {url} failed: {e}"),
            })?;

        let text = resp.into_string().map_err(|e| IndexerError::ExternalTool {
            tool: self.name.clone(),
            message: format!("reading response from {url} failed: {e}"),
        })?;
        self.parse_response(&text)
    }

    fn do_file(&self, path: &Path) -> Result<Option<ResultV2>> {
        let abs = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let path_str = normalize_path_for_url(&abs.to_string_lossy());
        let url = format!(
            "{}/identify/{}?{}",
            self.base_url,
            percent_encode(&path_str),
            self.query_string()
        );

        let resp = self
            .agent
            .get(&url)
            .set("Accept", "application/json")
            .call()
            .map_err(|e| IndexerError::ExternalTool {
                tool: self.name.clone(),
                message: format!("GET {url} failed: {e}"),
            })?;

        let text = resp.into_string().map_err(|e| IndexerError::ExternalTool {
            tool: self.name.clone(),
            message: format!("reading response from {url} failed: {e}"),
        })?;
        self.parse_response(&text)
    }

    fn can_handle(&self, _content_type: &str, _filename: &str) -> bool {
        true
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn caps(&self) -> ActionCapability {
        self.caps
    }

    fn weight(&self) -> u32 {
        10
    }
}

fn normalize_base_url(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else {
        format!("http://{trimmed}")
    }
}

fn normalize_path_for_url(path: &str) -> String {
    let without_verbatim = path.strip_prefix(r"\\?\").unwrap_or(path);
    without_verbatim.replace('\\', "/")
}

/// Percent-encodes bytes outside RFC 3986 unreserved characters (`A-Z a-z 0-9 - . _ ~`).
pub(crate) fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(byte as char);
            }
            b => {
                out.push('%');
                out.push(hex_upper(b >> 4));
                out.push(hex_upper(b & 0x0f));
            }
        }
    }
    out
}

fn hex_upper(nibble: u8) -> char {
    match nibble {
        0..=9 => (b'0' + nibble) as char,
        10..=15 => (b'A' + (nibble - 10)) as char,
        _ => '0',
    }
}

fn make_boundary() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("----indexer-rust-sf-{nanos:x}")
}

fn build_multipart_body(boundary: &str, filename: &str, content_type: &str, data: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(data.len() + 256);
    body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
    body.extend_from_slice(
        format!(
            "Content-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\n\
             Content-Type: {content_type}\r\n\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(data);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    body
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_url_and_path() {
        assert_eq!(normalize_base_url("localhost:5138"), "http://localhost:5138");
        assert_eq!(
            normalize_base_url("http://localhost:5138/"),
            "http://localhost:5138"
        );
        assert_eq!(
            normalize_path_for_url(r"\\?\C:\daten\test file.pdf"),
            "C:/daten/test file.pdf"
        );
    }

    #[test]
    fn percent_encode_windows_path() {
        assert_eq!(
            percent_encode("C:/Users/me/hello world.docx"),
            "C%3A%2FUsers%2Fme%2Fhello%20world.docx"
        );
    }

    #[test]
    fn parse_siegfried_json_with_maps() {
        let mut cfg = ConfigSiegfried::default();
        cfg.mime_map
            .insert("fmt/1840".to_string(), "application/x-wacz".to_string());
        cfg.type_map.insert(
            "fmt/1840".to_string(),
            TypeSubtype {
                file_type: "archive".to_string(),
                subtype: "wacz".to_string(),
            },
        );
        let action = ActionSiegfried::from_config("siegfried", &cfg);
        let sample = r#"{
            "siegfried": "1.11.9",
            "files": [{
                "filename": "sample.wacz",
                "filesize": 123,
                "errors": "",
                "matches": [{
                    "ns": "pronom",
                    "id": "fmt/1840",
                    "format": "Web Archive Collection Zipped",
                    "version": "1.1",
                    "mime": "",
                    "basis": "container match"
                }]
            }]
        }"#;
        let res = action.parse_response(sample).unwrap().unwrap();
        assert_eq!(res.pronom, "fmt/1840");
        assert_eq!(res.pronoms, vec!["fmt/1840"]);
        assert_eq!(res.mimetype, "application/x-wacz");
        assert_eq!(res.file_type, "archive");
        assert_eq!(res.subtype, "wacz");
        assert!(res.get_metadata("siegfried").is_some());
    }
}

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

//! Apache Tika HTTP client action ([`ActionTika`]) for metadata and full-text extraction.

use std::io::Read;
use std::path::Path;
use std::time::Duration;

use regex::Regex;
use serde_json::Value;

use crate::action::{Action, ActionCapability};
use crate::actions::parse_duration;
use crate::error::{IndexerError, Result};
use crate::result::ResultV2;

const DEFAULT_TIKA_TIMEOUT: Duration = Duration::from_secs(30);

/// HTTP client action for Apache Tika server metadata (`tika`) and full-text (`fulltext`) extraction.
pub struct ActionTika {
    name: String,
    url: String,
    agent: ureq::Agent,
    regexp_mime: Option<Regex>,
    regexp_mime_not: Option<Regex>,
    field: Option<String>,
    caps: ActionCapability,
}

impl ActionTika {
    /// Creates a Tika client action targeting `url`.
    ///
    /// When `field` is `Some(key)`, only that field is extracted from the first returned JSON
    /// object (used for `fulltext` extraction of `"X-TIKA:content"`). Otherwise the full
    /// response array is stored under `metadata[name]`.
    pub fn new(
        name: impl Into<String>,
        url: impl Into<String>,
        timeout: &str,
        regexp_mime: &str,
        regexp_mime_not: &str,
        field: Option<String>,
        online: bool,
    ) -> Result<Self> {
        let mut caps = ActionCapability::FILE_HEAD | ActionCapability::STREAM;
        if online {
            caps |= ActionCapability::ALL_PROTO;
        }
        let duration = parse_duration(timeout, DEFAULT_TIKA_TIMEOUT);
        let agent = ureq::AgentBuilder::new().timeout(duration).build();

        Ok(Self {
            name: name.into(),
            url: url.into(),
            agent,
            regexp_mime: if regexp_mime.is_empty() {
                None
            } else {
                Some(Regex::new(regexp_mime)?)
            },
            regexp_mime_not: if regexp_mime_not.is_empty() {
                None
            } else {
                Some(Regex::new(regexp_mime_not)?)
            },
            field: field.filter(|s| !s.is_empty()),
            caps,
        })
    }

    fn send_bytes(&self, bytes: Vec<u8>, filename: &str) -> Result<Option<ResultV2>> {
        if self.url.trim().is_empty() {
            return Err(IndexerError::ActionNotConfigured(self.name.clone()));
        }

        let safe_name = Path::new(filename)
            .file_name()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("file")
            .replace(['"', '\r', '\n'], "_");

        let resp = self
            .agent
            .put(&self.url)
            .set("Accept", "application/json")
            .set(
                "Content-Disposition",
                &format!("attachment; filename=\"{safe_name}\""),
            )
            .send_bytes(&bytes)
            .map_err(|e| IndexerError::ExternalTool {
                tool: self.name.clone(),
                message: format!("PUT {} failed: {e}", self.url),
            })?;

        let body = resp.into_string().map_err(|e| IndexerError::ExternalTool {
            tool: self.name.clone(),
            message: format!("reading response from {} failed: {e}", self.url),
        })?;

        self.parse_response(&body)
    }

    fn parse_response(&self, body: &str) -> Result<Option<ResultV2>> {
        let trimmed = body.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }

        let value: Value = serde_json::from_str(trimmed)?;
        let items: Vec<Value> = match value {
            Value::Array(arr) => arr,
            obj @ Value::Object(_) => vec![obj],
            other => vec![other],
        };

        let mut result = ResultV2::new();
        if let Some(field) = &self.field {
            if let Some(val) = items.first().and_then(|item| item.get(field)) {
                result.set_metadata(&self.name, val.clone());
            }
        } else {
            result.set_metadata(&self.name, &items);
        }

        if let Some(first) = items.first() {
            if let Some(ct) = first.get("Content-Type").and_then(Value::as_str) {
                if !ct.is_empty() {
                    result.mimetypes.push(ct.to_string());
                }
            }
            if let Some(dur_str) = first.get("xmpDM:duration").and_then(Value::as_str) {
                if let Ok(dur_f) = dur_str.parse::<f64>() {
                    if dur_f >= 0.0 {
                        result.duration = dur_f.floor() as u32;
                    }
                }
            } else if let Some(dur_f) = first.get("xmpDM:duration").and_then(Value::as_f64) {
                if dur_f >= 0.0 {
                    result.duration = dur_f.floor() as u32;
                }
            }
        }

        Ok(Some(result))
    }
}

impl Action for ActionTika {
    fn stream(
        &self,
        content_type: &str,
        reader: &mut dyn Read,
        filename: &str,
    ) -> Result<Option<ResultV2>> {
        if !self.can_handle(content_type, filename) {
            return Ok(None);
        }
        let mut data = Vec::new();
        reader.read_to_end(&mut data)?;
        self.send_bytes(data, filename)
    }

    fn do_file(&self, path: &Path) -> Result<Option<ResultV2>> {
        let filename = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        let data = std::fs::read(path)?;
        self.send_bytes(data, filename)
    }

    fn can_handle(&self, content_type: &str, _filename: &str) -> bool {
        if let Some(re) = &self.regexp_mime {
            if !re.is_match(content_type) {
                return false;
            }
        }
        if let Some(re) = &self.regexp_mime_not {
            if re.is_match(content_type) {
                return false;
            }
        }
        true
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn caps(&self) -> ActionCapability {
        self.caps
    }

    fn weight(&self) -> u32 {
        50
    }
}

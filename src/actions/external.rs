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

//! Generic HTTP microservice action ([`ActionExternal`]) configured via `[[External]]`.

use std::io::Read;
use std::path::Path;
use std::time::Duration;

use regex::Regex;
use serde_json::{json, Value};

use crate::action::{Action, ActionCapability};
use crate::actions::siegfried::percent_encode;
use crate::config::ConfigExternalAction;
use crate::error::{IndexerError, Result};
use crate::result::ResultV2;

/// HTTP invocation mode for an [`ActionExternal`] endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExternalCallType {
    /// Sends `GET` with the percent-encoded file path inserted at `%s` (or appended).
    Url,
    /// Sends `POST` with a JSON payload `{"filename": "<path>"}`.
    JsonPost,
}

/// Calls an external HTTP microservice configured via `[[External]]` in `config.toml`.
pub struct ActionExternal {
    name: String,
    address: String,
    call_type: ExternalCallType,
    mimetype: Option<Regex>,
    caps: ActionCapability,
    agent: ureq::Agent,
}

impl ActionExternal {
    /// Builds an external HTTP action from a single `[[External]]` config table.
    pub fn from_config(cfg: &ConfigExternalAction) -> Result<Self> {
        let call_type = match cfg.call_type.trim().to_ascii_uppercase().as_str() {
            "" | "EACTURL" => ExternalCallType::Url,
            "EACTJSONPOST" => ExternalCallType::JsonPost,
            other => {
                return Err(IndexerError::Other(format!(
                    "invalid external calltype: {other}"
                )));
            }
        };

        let mut caps = ActionCapability::empty();
        for cap in &cfg.action_capabilities {
            match cap.trim().to_ascii_uppercase().as_str() {
                "ACTFILE" => caps |= ActionCapability::FILE,
                "ACTHTTP" => caps |= ActionCapability::HTTP,
                "ACTHTTPS" => caps |= ActionCapability::HTTPS,
                "ACTHEAD" => caps |= ActionCapability::HEAD,
                "ACTSTREAM" => caps |= ActionCapability::STREAM,
                "ACTALLPROTO" => caps |= ActionCapability::ALL_PROTO,
                "ACTFILEHEAD" => caps |= ActionCapability::FILE_HEAD,
                "ACTFILEFULL" => caps |= ActionCapability::FILE_FULL,
                _ => {}
            }
        }
        if caps.is_empty() {
            caps = ActionCapability::FILE;
        }

        let mimetype = if cfg.mimetype.trim().is_empty() {
            None
        } else {
            Some(Regex::new(cfg.mimetype.trim())?)
        };

        Ok(Self {
            name: cfg.name.clone(),
            address: cfg.address.clone(),
            call_type,
            mimetype,
            caps,
            agent: ureq::AgentBuilder::new()
                .timeout(Duration::from_secs(30))
                .build(),
        })
    }
}

impl Action for ActionExternal {
    fn stream(
        &self,
        _content_type: &str,
        _reader: &mut dyn Read,
        _filename: &str,
    ) -> Result<Option<ResultV2>> {
        Err(IndexerError::Other(
            "external actions do not support streaming".to_string(),
        ))
    }

    fn do_file(&self, path: &Path) -> Result<Option<ResultV2>> {
        let path_str = path.to_string_lossy();
        let resp = match self.call_type {
            ExternalCallType::Url => {
                let encoded = percent_encode(&path_str);
                let url = if self.address.contains("%s") {
                    self.address.replace("%s", &encoded)
                } else {
                    format!("{}{}", self.address, encoded)
                };
                self.agent
                    .get(&url)
                    .set("Accept", "application/json")
                    .call()
                    .map_err(|e| IndexerError::ExternalTool {
                        tool: self.name.clone(),
                        message: format!("GET {url} failed: {e}"),
                    })?
            }
            ExternalCallType::JsonPost => {
                let payload = json!({
                    "filename": path_str,
                });
                let payload_bytes = serde_json::to_vec(&payload)?;
                self.agent
                    .post(&self.address)
                    .set("Accept", "application/json")
                    .set("Content-Type", "application/json")
                    .send_bytes(&payload_bytes)
                    .map_err(|e| IndexerError::ExternalTool {
                        tool: self.name.clone(),
                        message: format!("POST {} failed: {e}", self.address),
                    })?
            }
        };

        let body = resp.into_string().map_err(|e| IndexerError::ExternalTool {
            tool: self.name.clone(),
            message: format!("reading response from {} failed: {e}", self.address),
        })?;
        let val: Value = serde_json::from_str(&body)?;
        let mut result = ResultV2::new();
        result.set_metadata(&self.name, val);
        Ok(Some(result))
    }

    fn can_handle(&self, content_type: &str, _filename: &str) -> bool {
        match &self.mimetype {
            Some(re) => re.is_match(content_type),
            None => true,
        }
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn caps(&self) -> ActionCapability {
        self.caps
    }

    fn weight(&self) -> u32 {
        100
    }
}

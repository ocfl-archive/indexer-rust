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

//! ClamAV (`clamscan`) antivirus scanning action ([`ActionClamAv`]).

use std::io::Read;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use serde_json::json;

use crate::action::{Action, ActionCapability};
use crate::actions::parse_duration;
use crate::config::{ConfigClamAv, NAME_CLAMAV};
use crate::error::{IndexerError, Result};
use crate::result::ResultV2;

const DEFAULT_CLAMAV_TIMEOUT: Duration = Duration::from_secs(60);

/// Executes ClamAV (`clamscan`) antivirus scanning on local files.
pub struct ActionClamAv {
    name: String,
    clam_scan: String,
    wsl: bool,
    _timeout: Duration,
}

impl ActionClamAv {
    /// Creates a ClamAV action from `[Clamav]` configuration.
    pub fn from_config(name: impl Into<String>, cfg: &ConfigClamAv) -> Self {
        let name = name.into();
        let name = if name.is_empty() {
            NAME_CLAMAV.to_string()
        } else {
            name
        };
        let clam_scan = if cfg.clam_scan.trim().is_empty() {
            "clamscan".to_string()
        } else {
            cfg.clam_scan.trim().to_string()
        };
        Self {
            name,
            clam_scan,
            wsl: cfg.wsl,
            _timeout: parse_duration(&cfg.timeout, DEFAULT_CLAMAV_TIMEOUT),
        }
    }
}

impl Action for ActionClamAv {
    fn stream(
        &self,
        _content_type: &str,
        _reader: &mut dyn Read,
        _filename: &str,
    ) -> Result<Option<ResultV2>> {
        Err(IndexerError::Other(
            "clamav does not support streaming".to_string(),
        ))
    }

    fn do_file(&self, path: &Path) -> Result<Option<ResultV2>> {
        let mut cmd = if self.wsl {
            let mut c = Command::new("wsl");
            c.arg(&self.clam_scan);
            c
        } else {
            Command::new(&self.clam_scan)
        };
        let output = cmd
            .args(["--no-summary", &path.to_string_lossy()])
            .output()
            .map_err(|e| IndexerError::ExternalTool {
                tool: self.name.clone(),
                message: format!("failed to run '{}': {e}", self.clam_scan),
            })?;

        let code = output.status.code().unwrap_or(-1);
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();

        if code > 1 {
            return Err(IndexerError::ExternalTool {
                tool: self.name.clone(),
                message: format!("clamscan error (exit {code}): {stderr}"),
            });
        }

        let infected = code == 1;
        let mut result = ResultV2::new();
        result.set_metadata(
            &self.name,
            json!({
                "infected": infected,
                "output": stdout,
            }),
        );
        Ok(Some(result))
    }

    fn can_handle(&self, _content_type: &str, _filename: &str) -> bool {
        true
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn caps(&self) -> ActionCapability {
        ActionCapability::FILE_FULL
    }

    fn weight(&self) -> u32 {
        100
    }
}

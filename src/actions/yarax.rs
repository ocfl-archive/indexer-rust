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
use std::io::Read;
use std::path::Path;

use crate::action::{Action, ActionCapability};
use crate::config::{ConfigYaraX, NAME_YARAX};
use crate::error::{IndexerError, Result};
use crate::result::ResultV2;

/// YARA-X rule-based identification action.
///
/// Enable the `yarax` Cargo feature (`--features yarax`) to compile native `yara-x` support.
/// Without that feature, this action compiles cleanly and returns a descriptive error when enabled.
pub struct ActionYaraX {
    name: String,
    _rules_files: Vec<String>,
    _fast_scan: bool,
    _max_matches_per_pattern: usize,
    _stream_size: usize,
}

impl ActionYaraX {
    pub fn from_config(name: impl Into<String>, cfg: &ConfigYaraX) -> Result<Self> {
        let name = name.into();
        let name = if name.is_empty() {
            NAME_YARAX.to_string()
        } else {
            name
        };
        Ok(Self {
            name,
            _rules_files: cfg.rules_files.clone(),
            _fast_scan: cfg.fast_scan,
            _max_matches_per_pattern: cfg.max_matches_per_pattern,
            _stream_size: cfg.stream_size,
        })
    }
}

impl Action for ActionYaraX {
    fn stream(
        &self,
        _content_type: &str,
        _reader: &mut dyn Read,
        _filename: &str,
    ) -> Result<Option<ResultV2>> {
        Err(IndexerError::Other(
            "yarax action requires compiling with native yara-x support".to_string(),
        ))
    }

    fn do_file(&self, _path: &Path) -> Result<Option<ResultV2>> {
        Err(IndexerError::Other(
            "yarax action requires compiling with native yara-x support".to_string(),
        ))
    }

    fn can_handle(&self, _content_type: &str, _filename: &str) -> bool {
        true
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn caps(&self) -> ActionCapability {
        ActionCapability::FILE_HEAD | ActionCapability::STREAM
    }

    fn weight(&self) -> u32 {
        15
    }
}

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

//! Placeholder action ([`ActionNsrl`]) for NIST NSRL BadgerDB hash lookups.

use std::io::Read;
use std::path::Path;

use crate::action::{Action, ActionCapability};
use crate::config::{ConfigNsrl, NAME_NSRL};
use crate::error::{IndexerError, Result};
use crate::result::ResultV2;

/// Placeholder for NIST NSRL RDS BadgerDB hash lookups (Go's `DoV2` is also unimplemented).
pub struct ActionNsrl {
    name: String,
    badger_path: String,
}

impl ActionNsrl {
    /// Creates an NSRL placeholder action from `[NSRL]` configuration.
    pub fn from_config(name: impl Into<String>, cfg: &ConfigNsrl) -> Self {
        let name = name.into();
        let name = if name.is_empty() {
            NAME_NSRL.to_string()
        } else {
            name
        };
        Self {
            name,
            badger_path: cfg.badger.clone(),
        }
    }
}

impl Action for ActionNsrl {
    fn stream(
        &self,
        _content_type: &str,
        _reader: &mut dyn Read,
        _filename: &str,
    ) -> Result<Option<ResultV2>> {
        Err(IndexerError::Other(
            "nsrl action does not support streaming".to_string(),
        ))
    }

    fn do_file(&self, _path: &Path) -> Result<Option<ResultV2>> {
        Err(IndexerError::Other(format!(
            "nsrl BadgerDB lookup is not supported in Rust (path: '{}')",
            self.badger_path
        )))
    }

    fn can_handle(&self, _content_type: &str, _filename: &str) -> bool {
        true
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn caps(&self) -> ActionCapability {
        ActionCapability::FILE
    }

    fn weight(&self) -> u32 {
        100
    }
}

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

use bitflags::bitflags;
use regex::Regex;

use crate::error::Result;
use crate::result::ResultV2;

bitflags! {
    /// Execution capabilities and input source requirements for an `Action`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct ActionCapability: u32 {
        const FILE    = 1 << 0;
        const HTTP    = 1 << 1;
        const HTTPS   = 1 << 2;
        const HEAD    = 1 << 3;
        const STREAM  = 1 << 4;

        const ALL_PROTO = Self::FILE.bits() | Self::HTTP.bits() | Self::HTTPS.bits();
        const FILE_HEAD = Self::FILE.bits() | Self::HEAD.bits();
        const FILE_FULL = Self::FILE.bits();
    }
}

/// Identification or metadata extraction component in the indexer pipeline.
pub trait Action: Send + Sync {
    /// Executes analysis on a streaming reader.
    fn stream(
        &self,
        content_type: &str,
        reader: &mut dyn Read,
        filename: &str,
    ) -> Result<Option<ResultV2>>;

    /// Executes analysis on a local file on disk.
    fn do_file(&self, path: &Path) -> Result<Option<ResultV2>> {
        let mut file = std::fs::File::open(path)?;
        let filename = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        self.stream("", &mut file, filename)
    }

    /// Returns whether this action can handle the given content type or filename.
    fn can_handle(&self, content_type: &str, filename: &str) -> bool;

    /// Returns the unique action name.
    fn name(&self) -> &str;

    /// Returns the supported capability bitflags.
    fn caps(&self) -> ActionCapability;

    /// Returns the execution priority weight.
    fn weight(&self) -> u32;
}

/// Compiled MIME relevance weighting rule.
#[derive(Debug, Clone)]
pub struct MimeWeight {
    pub regex: Regex,
    pub weight: i32,
}

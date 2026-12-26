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

//! Core trait, capability flags, and MIME weighting types for pipeline actions.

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
        /// Action can read from a local filesystem path.
        const FILE    = 1 << 0;
        /// Action supports plain HTTP URLs.
        const HTTP    = 1 << 1;
        /// Action supports HTTPS URLs.
        const HTTPS   = 1 << 2;
        /// Action can inspect only the leading header bytes of an input.
        const HEAD    = 1 << 3;
        /// Action supports single-pass streaming via `Read`.
        const STREAM  = 1 << 4;

        /// Composite capability covering local files, HTTP, and HTTPS.
        const ALL_PROTO = Self::FILE.bits() | Self::HTTP.bits() | Self::HTTPS.bits();
        /// Composite capability for local file header inspection.
        const FILE_HEAD = Self::FILE.bits() | Self::HEAD.bits();
        /// Composite capability requiring the full local file on disk.
        const FILE_FULL = Self::FILE.bits();
    }
}

/// Identification or metadata extraction component in the indexer pipeline.
///
/// Implementations must be `Send + Sync` because [`crate::ActionDispatcher`] invokes them
/// concurrently across scoped worker threads.
pub trait Action: Send + Sync {
    /// Executes analysis on a streaming reader.
    ///
    /// Returns `Ok(None)` when the action determines the stream is not applicable or yields no
    /// result.
    fn stream(
        &self,
        content_type: &str,
        reader: &mut dyn Read,
        filename: &str,
    ) -> Result<Option<ResultV2>>;

    /// Executes analysis on a local file on disk.
    ///
    /// By default, opens `path` and delegates to [`Action::stream`]. Actions that benefit from
    /// seeking or passing a filesystem path directly (for example Siegfried, FFprobe, ImageMagick,
    /// ClamAV, or YARA-X) override this method.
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

    /// Returns the unique action name (also used as the key in [`ResultV2::metadata`]).
    fn name(&self) -> &str;

    /// Returns the supported capability bitflags.
    fn caps(&self) -> ActionCapability;

    /// Returns the execution priority weight (lower values indicate lighter/earlier actions).
    fn weight(&self) -> u32;
}

/// Compiled MIME relevance weighting rule used during final MIME selection.
#[derive(Debug, Clone)]
pub struct MimeWeight {
    /// Regular expression matched against candidate MIME strings.
    pub regex: Regex,
    /// Relevance score assigned on match (baseline default is `100`).
    pub weight: i32,
}

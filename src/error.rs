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
use std::io;

use thiserror::Error;

/// Error type for the indexer engine.
#[derive(Debug, Error)]
pub enum IndexerError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("TOML configuration error: {0}")]
    Config(#[from] toml::de::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("XML error: {0}")]
    Xml(#[from] quick_xml::Error),

    #[error("Regex error: {0}")]
    Regex(#[from] regex::Error),

    #[error("action '{0}' not configured")]
    ActionNotConfigured(String),

    #[error("unsupported digest algorithm: {0}")]
    UnsupportedDigest(String),

    #[error("external tool '{tool}' failed: {message}")]
    ExternalTool { tool: String, message: String },

    #[error("{0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, IndexerError>;

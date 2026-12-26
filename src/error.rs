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

//! Error types and crate-wide [`Result`] alias.

use std::io;

use thiserror::Error;

/// Error type for configuration, parsing, and action execution failures.
#[derive(Debug, Error)]
pub enum IndexerError {
    /// Underlying filesystem or stream I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    /// TOML deserialization failure when loading configuration.
    #[error("TOML configuration error: {0}")]
    Config(#[from] toml::de::Error),

    /// JSON serialization or deserialization failure.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    /// Streaming XML parsing failure.
    #[error("XML error: {0}")]
    Xml(#[from] quick_xml::Error),

    /// Invalid regular expression in configuration.
    #[error("Regex error: {0}")]
    Regex(#[from] regex::Error),

    /// Referenced action is missing a required endpoint or configuration.
    #[error("action '{0}' not configured")]
    ActionNotConfigured(String),

    /// Unknown cryptographic digest algorithm name in `[Checksum]`.
    #[error("unsupported digest algorithm: {0}")]
    UnsupportedDigest(String),

    /// Failure invoking an external CLI tool or HTTP microservice.
    #[error("external tool '{tool}' failed: {message}")]
    ExternalTool {
        /// Name of the failing action or tool.
        tool: String,
        /// Human-readable error detail.
        message: String,
    },

    /// Catch-all error for validation, unsupported modes, or library errors.
    #[error("{0}")]
    Other(String),
}

/// Convenience alias for `std::result::Result<T, IndexerError>`.
pub type Result<T> = std::result::Result<T, IndexerError>;

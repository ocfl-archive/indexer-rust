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

//! Streaming file format identification, checksumming, and metadata extraction engine.
//!
//! `indexer` is a Rust port of [`ocfl-archive/indexer`](https://github.com/ocfl-archive/indexer).
//! It provides a single-pass concurrent [`ActionDispatcher`] that fans input streams out to
//! pluggable [`Action`] implementations, merges their outputs into a unified [`ResultV2`], and
//! resolves conflicting MIME types using configurable regex relevance rules.
//!
//! # Quick Start
//!
//! ```no_run
//! use std::io::Cursor;
//! use indexer::{ActionDispatcher, Config};
//!
//! # fn main() -> indexer::Result<()> {
//! let mut cfg = Config::default_embedded()?;
//! cfg.siegfried.enabled = false;
//! cfg.checksum.enabled = true;
//! cfg.checksum.digest = vec!["sha256".into()];
//!
//! let dispatcher = ActionDispatcher::from_config(&cfg)?;
//! let data = b"hello world";
//! let result = dispatcher.stream(&mut Cursor::new(&data[..]), "hello.txt", None)?;
//! println!("{}", serde_json::to_string_pretty(&result)?);
//! # Ok(())
//! # }
//! ```
//!
//! # Modules
//!
//! - [`config`] — TOML configuration schema compatible with Go `ocfl-archive/indexer`.
//! - [`dispatcher`] — MIME sniffing, parallel fan-out streaming, file dispatch, and merging.
//! - [`action`] — Core [`Action`] trait, [`ActionCapability`] flags, and [`MimeWeight`] rules.
//! - [`actions`] — Built-in analyzers (Siegfried, checksum, XML, JSON, YARA-X, FFprobe,
//!   ImageMagick, Apache Tika, ClamAV, NSRL placeholder, and external HTTP actions).
//! - [`result`] — Unified [`ResultV2`] output model.
//! - [`error`] — Crate error type ([`IndexerError`]) and [`Result`] alias.

pub mod action;
pub mod actions;
pub mod config;
pub mod dispatcher;
pub mod error;
pub mod result;

pub use action::{Action, ActionCapability, MimeWeight};
pub use actions::{
    ActionChecksum, ActionClamAv, ActionExternal, ActionFfprobe, ActionIdentify, ActionJson,
    ActionNsrl, ActionSiegfried, ActionTika, ActionXml, ActionYaraX,
};
pub use config::Config;
pub use dispatcher::ActionDispatcher;
pub use error::{IndexerError, Result};
pub use result::ResultV2;

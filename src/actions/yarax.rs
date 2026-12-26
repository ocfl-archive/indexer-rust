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

//! Native YARA-X rule-based scanning action ([`ActionYaraX`]).

use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Map, Value, json};
use yara_x::{Compiler, MetaValue, Rules, ScanResults, Scanner, SourceCode};

use crate::action::{Action, ActionCapability};
use crate::actions::parse_duration;
use crate::config::{ConfigYaraX, NAME_YARAX};
use crate::error::{IndexerError, Result};
use crate::result::ResultV2;

const DEFAULT_STREAM_SIZE: usize = 64 * 1024 * 1024;

/// YARA-X rule-based identification action using native `yara-x`.
pub struct ActionYaraX {
    name: String,
    rules: Arc<Rules>,
    fast_scan: bool,
    timeout: Duration,
    max_matches_per_pattern: usize,
    stream_size: usize,
}

impl ActionYaraX {
    /// Builds a YARA-X action from `[YaraX]` configuration.
    ///
    /// Compiles one or more `.yar` source files when `cfg.compiled` is `false`, or deserializes
    /// exactly one pre-compiled rules file when `cfg.compiled` is `true`.
    pub fn from_config(name: impl Into<String>, cfg: &ConfigYaraX) -> Result<Self> {
        let name = name.into();
        let name = if name.is_empty() {
            NAME_YARAX.to_string()
        } else {
            name
        };

        if cfg.rules_files.is_empty() {
            return Err(IndexerError::Other(
                "yarax requires at least one rules file".to_string(),
            ));
        }

        let rules = if cfg.compiled {
            if cfg.rules_files.len() != 1 {
                return Err(IndexerError::Other(
                    "yarax compiled mode expects exactly one rules file".to_string(),
                ));
            }
            let bytes = std::fs::read(&cfg.rules_files[0])?;
            Rules::deserialize(&bytes).map_err(|e| {
                IndexerError::Other(format!(
                    "failed to deserialize compiled yarax rules '{}': {e}",
                    cfg.rules_files[0]
                ))
            })?
        } else {
            let mut compiler = Compiler::new();
            for path in &cfg.rules_files {
                let bytes = std::fs::read(path)?;
                let source = SourceCode::from(bytes.as_slice()).with_origin(path.as_str());
                compiler.add_source(source).map_err(|e| {
                    IndexerError::Other(format!("failed to compile yarax rules '{path}': {e}"))
                })?;
            }
            compiler.build()
        };

        let stream_size = if cfg.stream_size > 0 {
            cfg.stream_size
        } else {
            DEFAULT_STREAM_SIZE
        };

        Ok(Self {
            name,
            rules: Arc::new(rules),
            fast_scan: cfg.fast_scan,
            timeout: parse_duration(&cfg.timeout, Duration::ZERO),
            max_matches_per_pattern: cfg.max_matches_per_pattern,
            stream_size,
        })
    }

    fn make_scanner(&self) -> Scanner<'_> {
        let mut scanner = Scanner::new(&self.rules);
        scanner.fast_scan(self.fast_scan);
        if !self.timeout.is_zero() {
            scanner.set_timeout(self.timeout);
        }
        if self.max_matches_per_pattern > 0 {
            scanner.max_matches_per_pattern(self.max_matches_per_pattern);
        }
        scanner
    }

    fn build_result(&self, scan_results: ScanResults<'_, '_>) -> ResultV2 {
        let mut matched_rules = Vec::new();
        for rule in scan_results.matching_rules() {
            let tags: Vec<String> = rule.tags().map(|t| t.identifier().to_string()).collect();
            let mut metadata = Map::new();
            for (key, value) in rule.metadata() {
                metadata.insert(key.to_string(), meta_value_to_json(value));
            }
            matched_rules.push(json!({
                "identifier": rule.identifier(),
                "namespace": rule.namespace(),
                "tags": tags,
                "metadata": metadata,
            }));
        }

        let mut result = ResultV2::new();
        result.set_metadata(
            &self.name,
            json!({
                "matched": !matched_rules.is_empty(),
                "rules": matched_rules,
            }),
        );
        result
    }
}

fn meta_value_to_json(value: MetaValue<'_>) -> Value {
    match value {
        MetaValue::Integer(v) => Value::from(v),
        MetaValue::Float(v) => Value::from(v),
        MetaValue::Bool(v) => Value::from(v),
        MetaValue::String(v) => Value::from(v),
        MetaValue::Bytes(v) => Value::from(hex::encode(v)),
    }
}

impl Action for ActionYaraX {
    fn stream(
        &self,
        _content_type: &str,
        reader: &mut dyn Read,
        _filename: &str,
    ) -> Result<Option<ResultV2>> {
        let mut buf = Vec::new();
        let mut limited = reader.take(self.stream_size as u64);
        limited.read_to_end(&mut buf)?;

        let mut scanner = self.make_scanner();
        let scan_results = scanner
            .scan(&buf)
            .map_err(|e| IndexerError::Other(format!("yarax scan error: {e}")))?;
        Ok(Some(self.build_result(scan_results)))
    }

    fn do_file(&self, path: &Path) -> Result<Option<ResultV2>> {
        let mut scanner = self.make_scanner();
        let scan_results = scanner
            .scan_file(path)
            .map_err(|e| IndexerError::Other(format!("yarax scan error: {e}")))?;
        Ok(Some(self.build_result(scan_results)))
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

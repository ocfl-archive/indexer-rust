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

//! JSON schema-heuristic format identification action ([`ActionJson`]).

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;

use crate::action::{Action, ActionCapability};
use crate::config::{ConfigJsonFormat, NAME_JSON};
use crate::error::Result;
use crate::result::ResultV2;

#[derive(Debug, Clone)]
struct NormalizedJsonFormat {
    mandatory_fields: Vec<String>,
    optional_fields: Vec<String>,
    num_optionals: usize,
    pronom: String,
    mime: String,
    file_type: String,
    subtype: String,
}

/// Identifies JSON formats by collecting object keys from a JSON stream.
pub struct ActionJson {
    name: String,
    formats: BTreeMap<String, NormalizedJsonFormat>,
}

impl ActionJson {
    /// Creates a JSON format matcher from `[JSON.Format.*]` configuration rules.
    ///
    /// All mandatory and optional field names are normalized to lowercase for case-insensitive
    /// matching.
    pub fn new(name: impl Into<String>, formats: BTreeMap<String, ConfigJsonFormat>) -> Self {
        let name = name.into();
        let name = if name.is_empty() {
            NAME_JSON.to_string()
        } else {
            name
        };

        let normalized = formats
            .into_iter()
            .map(|(key, value)| {
                (
                    key,
                    NormalizedJsonFormat {
                        mandatory_fields: value
                            .mandatory_fields
                            .into_iter()
                            .map(|f| f.to_ascii_lowercase())
                            .collect(),
                        optional_fields: value
                            .optional_fields
                            .into_iter()
                            .map(|f| f.to_ascii_lowercase())
                            .collect(),
                        num_optionals: value.num_optionals,
                        pronom: value.pronom,
                        mime: value.mime,
                        file_type: value.file_type,
                        subtype: value.subtype,
                    },
                )
            })
            .collect();

        Self {
            name,
            formats: normalized,
        }
    }
}

/// Extracts all lowercased JSON object field names from a reader using `serde_json::Value`.
/// Handles nested objects and arrays cleanly.
fn extract_json_field_set(reader: &mut dyn Read) -> Result<BTreeSet<String>> {
    let mut fields = BTreeSet::new();
    let value: serde_json::Value = match serde_json::from_reader(reader) {
        Ok(v) => v,
        Err(_) => return Ok(fields),
    };
    collect_keys(&value, &mut fields);
    Ok(fields)
}

fn collect_keys(value: &serde_json::Value, fields: &mut BTreeSet<String>) {
    match value {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                fields.insert(k.to_ascii_lowercase());
                collect_keys(v, fields);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_keys(item, fields);
            }
        }
        _ => {}
    }
}

impl Action for ActionJson {
    fn stream(
        &self,
        _content_type: &str,
        reader: &mut dyn Read,
        _filename: &str,
    ) -> Result<Option<ResultV2>> {
        let field_set = extract_json_field_set(reader)?;
        if field_set.is_empty() {
            return Ok(None);
        }

        let mut found: Option<&NormalizedJsonFormat> = None;
        for format in self.formats.values() {
            if !format
                .mandatory_fields
                .iter()
                .all(|key| field_set.contains(key))
            {
                continue;
            }
            let mut optional_count = 0usize;
            for key in &format.optional_fields {
                if field_set.contains(key) {
                    optional_count += 1;
                    if optional_count >= format.num_optionals {
                        break;
                    }
                }
            }
            if optional_count < format.num_optionals {
                continue;
            }
            found = Some(format);
            break;
        }

        let Some(format) = found else {
            return Ok(None);
        };

        let mut result = ResultV2::new();
        if !format.mime.is_empty() {
            result.mimetype = format.mime.clone();
            result.mimetypes.push(format.mime.clone());
        }
        if !format.pronom.is_empty() {
            result.pronom = format.pronom.clone();
            result.pronoms.push(format.pronom.clone());
        }
        result.file_type = format.file_type.clone();
        result.subtype = format.subtype.clone();
        let sorted: Vec<String> = field_set.into_iter().collect();
        result.set_metadata(&self.name, sorted);
        Ok(Some(result))
    }

    fn can_handle(&self, content_type: &str, filename: &str) -> bool {
        if Path::new(filename)
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        {
            return true;
        }
        let media_type = content_type
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        matches!(media_type.as_str(), "application/json" | "text/plain")
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn caps(&self) -> ActionCapability {
        ActionCapability::FILE_HEAD | ActionCapability::STREAM
    }

    fn weight(&self) -> u32 {
        10
    }
}

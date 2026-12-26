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
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Unified metadata and format identification output mirroring Go/Java `ResultV2`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ResultV2 {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub errors: BTreeMap<String, String>,

    #[serde(default)]
    pub mimetype: String,

    #[serde(default)]
    pub mimetypes: Vec<String>,

    #[serde(default)]
    pub pronom: String,

    #[serde(default)]
    pub pronoms: Vec<String>,

    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub checksum: BTreeMap<String, String>,

    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub width: u32,

    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub height: u32,

    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub duration: u32,

    #[serde(default)]
    pub size: u64,

    #[serde(default)]
    pub metadata: BTreeMap<String, Value>,

    #[serde(rename = "type", default)]
    pub file_type: String,

    #[serde(default)]
    pub subtype: String,
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

impl ResultV2 {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_metadata<T: Serialize>(&mut self, key: impl Into<String>, value: T) {
        if let Ok(json_val) = serde_json::to_value(value) {
            self.metadata.insert(key.into(), json_val);
        }
    }

    pub fn get_metadata(&self, key: &str) -> Option<&Value> {
        self.metadata.get(key)
    }

    /// Merges another `ResultV2` into `self` following the Go `ResultV2.Merge` semantics.
    pub fn merge(&mut self, other: ResultV2) {
        if !other.mimetypes.is_empty() {
            self.mimetypes.extend(other.mimetypes);
            self.mimetypes.sort();
            self.mimetypes.dedup();
        }
        if !other.pronoms.is_empty() {
            self.pronoms.extend(other.pronoms);
            self.pronoms.sort();
            self.pronoms.dedup();
        }
        self.checksum.extend(other.checksum);

        if !other.mimetype.is_empty() {
            self.mimetype = other.mimetype;
        }
        if !other.pronom.is_empty() {
            self.pronom = other.pronom;
        }
        if other.width > self.width {
            self.width = other.width;
        }
        if other.height > self.height {
            self.height = other.height;
        }
        if other.duration > self.duration {
            self.duration = other.duration;
        }
        if other.size > self.size {
            self.size = other.size;
        }
        self.metadata.extend(other.metadata);
        self.errors.extend(other.errors);

        if !other.file_type.is_empty() {
            self.file_type = other.file_type;
            self.subtype = other.subtype;
        }
    }
}

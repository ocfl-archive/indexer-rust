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

//! Built-in and external [`crate::Action`] implementations.
//!
//! Each module provides a focused analyzer that can be registered directly with
//! [`crate::ActionDispatcher::register`] or instantiated automatically via
//! [`crate::ActionDispatcher::from_config`].

pub mod checksum;
pub mod clamav;
pub mod external;
pub mod ffprobe;
pub mod identify;
pub mod json;
pub mod nsrl;
pub mod siegfried;
pub mod tika;
pub mod xml;
pub mod yarax;

use std::time::Duration;

pub use checksum::ActionChecksum;
pub use clamav::ActionClamAv;
pub use external::ActionExternal;
pub use ffprobe::ActionFfprobe;
pub use identify::ActionIdentify;
pub use json::ActionJson;
pub use nsrl::ActionNsrl;
pub use siegfried::ActionSiegfried;
pub use tika::ActionTika;
pub use xml::ActionXml;
pub use yarax::ActionYaraX;

/// Parses simple Go-style duration strings such as `"30s"`, `"500ms"`, `"2m"`, or bare seconds.
pub fn parse_duration(spec: &str, default: Duration) -> Duration {
    let s = spec.trim();
    if s.is_empty() || s == "0" || s == "0s" {
        return default;
    }
    if let Some(ms) = s.strip_suffix("ms") {
        return ms
            .trim()
            .parse::<u64>()
            .map(Duration::from_millis)
            .unwrap_or(default);
    }
    if let Some(secs) = s.strip_suffix('s') {
        return secs
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|v| *v > 0.0)
            .map(Duration::from_secs_f64)
            .unwrap_or(default);
    }
    if let Some(mins) = s.strip_suffix('m') {
        return mins
            .trim()
            .parse::<u64>()
            .map(|v| Duration::from_secs(v * 60))
            .unwrap_or(default);
    }
    if let Some(hours) = s.strip_suffix('h') {
        return hours
            .trim()
            .parse::<u64>()
            .map(|v| Duration::from_secs(v * 3600))
            .unwrap_or(default);
    }
    s.parse::<u64>()
        .map(Duration::from_secs)
        .unwrap_or(default)
}

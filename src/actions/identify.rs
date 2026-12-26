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

//! Image metadata and frame geometry extraction action ([`ActionIdentify`]) backed by ImageMagick.

use std::io::{self, Read};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::LazyLock;
use std::time::Duration;

use regex::Regex;
use serde_json::{json, Value};

use crate::action::{Action, ActionCapability};
use crate::actions::parse_duration;
use crate::config::{ConfigImageMagick, NAME_IDENTIFY};
use crate::error::{IndexerError, Result};
use crate::result::ResultV2;

const DEFAULT_IDENTIFY_TIMEOUT: Duration = Duration::from_secs(30);

static REGEX_IMAGE_MIME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^image/").unwrap());

const IMAGE_EXTENSIONS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "bmp", "tif", "tiff", "webp", "svg", "ico", "heic", "heif",
    "avif", "psd", "exr", "jp2", "j2k", "jxl", "ppm", "pgm", "pbm", "pnm", "dds", "cr2", "nef",
    "dng", "arw", "orf", "rw2", "raf", "pef",
];

/// Extracts image geometry, MIME type, format subtype, and frame details using ImageMagick.
pub struct ActionIdentify {
    name: String,
    convert: String,
    wsl: bool,
    _timeout: Duration,
    caps: ActionCapability,
}

impl ActionIdentify {
    /// Creates an ImageMagick identification action from `[ImageMagick]` configuration.
    pub fn from_config(name: impl Into<String>, cfg: &ConfigImageMagick) -> Self {
        let name = name.into();
        let name = if name.is_empty() {
            NAME_IDENTIFY.to_string()
        } else {
            name
        };
        let convert = if !cfg.convert.trim().is_empty() {
            cfg.convert.trim().to_string()
        } else if !cfg.identify.trim().is_empty() {
            cfg.identify.trim().to_string()
        } else {
            "magick".to_string()
        };
        let mut caps = ActionCapability::FILE_HEAD | ActionCapability::STREAM;
        if cfg.online {
            caps |= ActionCapability::ALL_PROTO;
        }
        Self {
            name,
            convert,
            wsl: cfg.wsl,
            _timeout: parse_duration(&cfg.timeout, DEFAULT_IDENTIFY_TIMEOUT),
            caps,
        }
    }

    fn build_command(&self, input_arg: &str) -> Command {
        let parts: Vec<&str> = self.convert.split_whitespace().collect();
        let mut cmd = if self.wsl {
            let mut c = Command::new("wsl");
            for p in &parts {
                c.arg(p);
            }
            c
        } else if let Some((bin, rest)) = parts.split_first() {
            let mut c = Command::new(bin);
            for p in rest {
                c.arg(p);
            }
            c
        } else {
            Command::new("magick")
        };
        cmd.arg(input_arg).arg("json:-");
        cmd
    }

    fn parse_output(&self, stdout: &[u8], filename: &str) -> Result<Option<ResultV2>> {
        let text = std::str::from_utf8(stdout)
            .map_err(|e| IndexerError::ExternalTool {
                tool: self.name.clone(),
                message: format!("invalid utf-8 from imagemagick: {e}"),
            })?
            .trim();
        if text.is_empty() {
            return Ok(None);
        }

        let value: Value = serde_json::from_str(text)?;
        let items: Vec<Value> = match value {
            Value::Array(arr) => arr,
            obj => vec![obj],
        };
        if items.is_empty() {
            return Ok(None);
        }

        let mut result = ResultV2::new();
        let mut frames = Vec::new();
        let mut subtype = String::new();

        for item in &items {
            let Some(image) = item.get("image") else {
                continue;
            };
            if let Some(mime) = image.get("mimeType").and_then(Value::as_str) {
                if !mime.is_empty() {
                    result.mimetypes.push(mime.to_string());
                }
            }
            if subtype.is_empty() {
                if let Some(fmt) = image.get("format").and_then(Value::as_str) {
                    subtype = fmt.to_string();
                }
            }
            if let Some(geom) = image.get("geometry") {
                let w = geom.get("width").and_then(Value::as_u64).unwrap_or(0) as u32;
                let h = geom.get("height").and_then(Value::as_u64).unwrap_or(0) as u32;
                let x = geom.get("x").and_then(Value::as_u64).unwrap_or(0) as u32;
                let y = geom.get("y").and_then(Value::as_u64).unwrap_or(0) as u32;
                result.width = result.width.max(w.saturating_add(x));
                result.height = result.height.max(h.saturating_add(y));
                frames.push(geom.clone());
            }
        }

        let mut first = items[0].clone();
        if let Some(img_obj) = first.get_mut("image").and_then(Value::as_object_mut) {
            img_obj.insert("name".to_string(), Value::String(filename.to_string()));
        }

        result.mimetypes.sort();
        result.mimetypes.dedup();
        if let Some(first_mime) = result.mimetypes.first() {
            result.mimetype = first_mime.clone();
        }
        result.file_type = if subtype.eq_ignore_ascii_case("PDF") {
            "text".to_string()
        } else {
            "image".to_string()
        };
        result.subtype = subtype;
        result.set_metadata(
            &self.name,
            json!({
                "magick": first,
                "frames": frames,
            }),
        );
        Ok(Some(result))
    }
}

impl Action for ActionIdentify {
    fn stream(
        &self,
        content_type: &str,
        reader: &mut dyn Read,
        filename: &str,
    ) -> Result<Option<ResultV2>> {
        if !self.can_handle(content_type, filename) {
            return Ok(None);
        }
        if matches!(content_type, "audio" | "video" | "pdf")
            || content_type.starts_with("audio/")
            || content_type.starts_with("video/")
        {
            return Ok(None);
        }

        let mut child = self
            .build_command("-")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| IndexerError::ExternalTool {
                tool: self.name.clone(),
                message: format!("failed to spawn '{}': {e}", self.convert),
            })?;

        if let Some(mut stdin) = child.stdin.take() {
            let _ = io::copy(reader, &mut stdin);
        }
        let output = child.wait_with_output()?;
        if !output.status.success() {
            return Err(IndexerError::ExternalTool {
                tool: self.name.clone(),
                message: format!("exited with status {}", output.status),
            });
        }
        self.parse_output(&output.stdout, filename)
    }

    fn do_file(&self, path: &Path) -> Result<Option<ResultV2>> {
        let filename = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        if !self.can_handle("", filename) {
            return Ok(None);
        }
        let output = self
            .build_command(&path.to_string_lossy())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .map_err(|e| IndexerError::ExternalTool {
                tool: self.name.clone(),
                message: format!("failed to run '{}': {e}", self.convert),
            })?;
        if !output.status.success() {
            return Err(IndexerError::ExternalTool {
                tool: self.name.clone(),
                message: format!("exited with status {}", output.status),
            });
        }
        self.parse_output(&output.stdout, filename)
    }

    fn can_handle(&self, content_type: &str, filename: &str) -> bool {
        if REGEX_IMAGE_MIME.is_match(content_type) {
            return true;
        }
        Path::new(filename)
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| IMAGE_EXTENSIONS.iter().any(|m| ext.eq_ignore_ascii_case(m)))
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn caps(&self) -> ActionCapability {
        self.caps
    }

    fn weight(&self) -> u32 {
        50
    }
}

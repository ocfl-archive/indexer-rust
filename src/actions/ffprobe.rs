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

//! Audio/video metadata extraction action ([`ActionFfprobe`]) backed by `ffprobe`.

use std::io::{self, Read};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::LazyLock;
use std::time::Duration;

use regex::Regex;
use serde_json::Value;

use crate::action::{Action, ActionCapability};
use crate::actions::parse_duration;
use crate::config::{ConfigFfmpeg, FfmpegMime, NAME_FFPROBE};
use crate::error::{IndexerError, Result};
use crate::result::ResultV2;

const DEFAULT_FFPROBE_TIMEOUT: Duration = Duration::from_secs(15);

static REGEX_FFPROBE_MIME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^((audio|video)/.*)|(application/mp4)|(application/mpeg)$").unwrap()
});

const MEDIA_EXTENSIONS: &[&str] = &[
    "3g2", "3gp", "amv", "asf", "avi", "drc", "flv", "f4v", "f4p", "f4a", "f4b", "gif", "gifv",
    "m4v", "mkv", "mng", "mov", "qt", "mp4", "mpg", "mp2", "mpeg", "mpe", "mpv", "m2v", "mts",
    "m2ts", "ts", "mxf", "nsv", "ogv", "ogg", "rm", "rmvb", "roq", "svi", "viv", "vob", "webm",
    "wmv", "yuv", "aa", "aac", "aax", "act", "aiff", "alac", "amr", "ape", "au", "awb", "dss",
    "dvf", "flac", "gsm", "iklax", "ivs", "m4a", "m4b", "m4p", "mmf", "mp3", "mpc", "msv", "nmf",
    "oga", "mogg", "opus", "ra", "raw", "rf64", "sln", "tta", "voc", "vox", "wav", "wma", "wv",
    "8svx", "cda",
];

/// Extracts technical audio/video metadata and dimensions using `ffprobe`.
pub struct ActionFfprobe {
    name: String,
    ffprobe: String,
    wsl: bool,
    _timeout: Duration,
    caps: ActionCapability,
    mime_rules: Vec<FfmpegMime>,
}

impl ActionFfprobe {
    /// Creates an FFprobe action from `[FFMPEG]` configuration.
    pub fn from_config(name: impl Into<String>, cfg: &ConfigFfmpeg) -> Self {
        let name = name.into();
        let name = if name.is_empty() {
            NAME_FFPROBE.to_string()
        } else {
            name
        };
        let ffprobe = if cfg.ffprobe.trim().is_empty() {
            "ffprobe".to_string()
        } else {
            cfg.ffprobe.trim().to_string()
        };
        let mut caps = ActionCapability::FILE_HEAD | ActionCapability::STREAM;
        if cfg.online {
            caps |= ActionCapability::ALL_PROTO;
        }
        Self {
            name,
            ffprobe,
            wsl: cfg.wsl,
            _timeout: parse_duration(&cfg.timeout, DEFAULT_FFPROBE_TIMEOUT),
            caps,
            mime_rules: cfg.mime.clone(),
        }
    }

    fn build_command(&self, input_arg: &str) -> Command {
        let mut cmd = if self.wsl {
            let mut c = Command::new("wsl");
            c.arg(&self.ffprobe);
            c
        } else {
            Command::new(&self.ffprobe)
        };
        cmd.args([
            "-i",
            input_arg,
            "-v",
            "quiet",
            "-print_format",
            "json",
            "-show_format",
            "-show_streams",
            "-show_error",
        ]);
        cmd
    }

    fn parse_output(&self, stdout: &[u8]) -> Result<Option<ResultV2>> {
        if stdout.is_empty() {
            return Ok(None);
        }
        let json: Value = serde_json::from_slice(stdout)?;
        let mut result = ResultV2::new();

        let mut has_video = false;
        let mut has_audio = false;
        if let Some(streams) = json.get("streams").and_then(Value::as_array) {
            for stream in streams {
                match stream.get("codec_type").and_then(Value::as_str) {
                    Some("video") => {
                        has_video = true;
                        if let Some(w) = stream.get("width").and_then(Value::as_u64) {
                            result.width = result.width.max(w as u32);
                        }
                        if let Some(h) = stream.get("height").and_then(Value::as_u64) {
                            result.height = result.height.max(h as u32);
                        }
                    }
                    Some("audio") => {
                        has_audio = true;
                    }
                    _ => {}
                }
                if let Some(dur) = parse_json_duration(stream.get("duration")) {
                    result.duration = result.duration.max(dur);
                }
            }
        }

        if let Some(format) = json.get("format") {
            if let Some(dur) = parse_json_duration(format.get("duration")) {
                result.duration = result.duration.max(dur);
            }
            if let Some(fmt_name) = format.get("format_name").and_then(Value::as_str) {
                for rule in &self.mime_rules {
                    if rule.video == has_video
                        && rule.audio == has_audio
                        && fmt_name
                            .split(',')
                            .any(|part| part.trim().eq_ignore_ascii_case(&rule.format))
                    {
                        if !rule.mime.is_empty() {
                            result.mimetypes.push(rule.mime.clone());
                            result.mimetype = rule.mime.clone();
                        }
                        break;
                    }
                }
            }
        }

        if has_video {
            result.file_type = "video".to_string();
        } else if has_audio {
            result.file_type = "audio".to_string();
        }

        result.set_metadata(&self.name, json);
        Ok(Some(result))
    }
}

fn parse_json_duration(value: Option<&Value>) -> Option<u32> {
    let v = value?;
    if let Some(s) = v.as_str() {
        return s.parse::<f64>().ok().map(|d| d.round() as u32);
    }
    v.as_f64().map(|d| d.round() as u32)
}

impl Action for ActionFfprobe {
    fn stream(
        &self,
        content_type: &str,
        reader: &mut dyn Read,
        filename: &str,
    ) -> Result<Option<ResultV2>> {
        if !self.can_handle(content_type, filename) {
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
                message: format!("failed to spawn '{}': {e}", self.ffprobe),
            })?;

        if let Some(mut stdin) = child.stdin.take() {
            let _ = io::copy(reader, &mut stdin);
        }
        let output = child.wait_with_output()?;
        self.parse_output(&output.stdout)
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
                message: format!("failed to run '{}': {e}", self.ffprobe),
            })?;
        self.parse_output(&output.stdout)
    }

    fn can_handle(&self, content_type: &str, filename: &str) -> bool {
        if REGEX_FFPROBE_MIME.is_match(content_type) {
            return true;
        }
        Path::new(filename)
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| MEDIA_EXTENSIONS.iter().any(|m| ext.eq_ignore_ascii_case(m)))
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

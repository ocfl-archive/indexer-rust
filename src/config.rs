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

//! TOML configuration schema compatible with Go `ocfl-archive/indexer`.
//!
//! All structs use `#[serde(default)]` and `#[serde(alias = ...)]` so both Go-style
//! `PascalCase`/`CamelCase` keys and lowercase keys deserialize cleanly.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::Result;

/// Embedded default TOML configuration compiled from `data/default.toml`.
pub const DEFAULT_CONFIG_TOML: &str = include_str!("../data/default.toml");

/// Default action name for [`crate::ActionSiegfried`].
pub const NAME_SIEGFRIED: &str = "siegfried";
/// Default action name for [`crate::ActionXml`].
pub const NAME_XML: &str = "xml";
/// Default action name for [`crate::ActionJson`].
pub const NAME_JSON: &str = "json";
/// Default action name for [`crate::ActionChecksum`].
pub const NAME_CHECKSUM: &str = "checksum";
/// Default action name for [`crate::ActionFfprobe`].
pub const NAME_FFPROBE: &str = "ffprobe";
/// Default action name for [`crate::ActionIdentify`].
pub const NAME_IDENTIFY: &str = "identify";
/// Default action name for Apache Tika metadata extraction.
pub const NAME_TIKA: &str = "tika";
/// Default action name for Apache Tika full-text extraction.
pub const NAME_FULLTEXT: &str = "fulltext";
/// Default action name for [`crate::ActionClamAv`].
pub const NAME_CLAMAV: &str = "clamav";
/// Default action name for [`crate::ActionNsrl`].
pub const NAME_NSRL: &str = "nsrl";
/// Default action name for [`crate::ActionYaraX`].
pub const NAME_YARAX: &str = "yarax";

/// Main configuration structure matching the Go `ocfl-archive/indexer` TOML schema,
/// except `[Siegfried]` which is adapted for `sf -serve` server mode.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    #[serde(alias = "Enabled")]
    pub enabled: bool,
    #[serde(alias = "LocalCache", alias = "localcache")]
    pub local_cache: bool,
    #[serde(alias = "TempDir", alias = "tempdir")]
    pub temp_dir: String,
    #[serde(alias = "Optimize")]
    pub optimize: bool,
    #[serde(alias = "HeaderTimeout", alias = "headertimeout")]
    pub header_timeout: String,
    #[serde(alias = "HeaderSize", alias = "headersize")]
    pub header_size: u64,
    #[serde(alias = "DownloadMime", alias = "forcedownload")]
    pub force_download: String,
    #[serde(alias = "MaxDownloadSize", alias = "maxdownloadsize")]
    pub max_download_size: u64,
    #[serde(alias = "Siegfried")]
    pub siegfried: ConfigSiegfried,
    #[serde(alias = "Checksum")]
    pub checksum: ConfigChecksum,
    #[serde(alias = "FFMPEG")]
    pub ffmpeg: ConfigFfmpeg,
    #[serde(alias = "ImageMagick", alias = "imagemagick")]
    pub image_magick: ConfigImageMagick,
    #[serde(alias = "Tika")]
    pub tika: ConfigTika,
    #[serde(alias = "XML")]
    pub xml: ConfigXml,
    #[serde(alias = "JSON")]
    pub json: ConfigJson,
    #[serde(alias = "External", alias = "external")]
    pub external: Vec<ConfigExternalAction>,
    #[serde(alias = "FileMap", alias = "filemap")]
    pub file_map: Vec<ConfigFileMap>,
    #[serde(alias = "URLRegexp", alias = "urlregexp")]
    pub url_regexp: Vec<String>,
    #[serde(alias = "NSRL", alias = "nsrl")]
    pub nsrl: ConfigNsrl,
    #[serde(alias = "Clamav", alias = "ClamAV", alias = "clamav")]
    pub clamav: ConfigClamAv,
    #[serde(alias = "YaraX", alias = "yarax")]
    pub yara_x: ConfigYaraX,
    #[serde(alias = "MimeRelevance", alias = "mimerelevance")]
    pub mime_relevance: BTreeMap<String, ConfigMimeWeight>,
}

impl Config {
    /// Loads the embedded `default.toml` configuration.
    pub fn default_embedded() -> Result<Self> {
        Ok(toml::from_str(DEFAULT_CONFIG_TOML)?)
    }

    /// Loads configuration from a TOML file.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let content = fs::read_to_string(path)?;
        Ok(toml::from_str(&content)?)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ConfigChecksum {
    #[serde(alias = "Enabled")]
    pub enabled: bool,
    #[serde(alias = "Name")]
    pub name: String,
    #[serde(alias = "Digest")]
    pub digest: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TypeSubtype {
    #[serde(alias = "Type")]
    pub file_type: String,
    #[serde(alias = "Subtype")]
    pub subtype: String,
}

/// Configuration for Siegfried running in HTTP server mode (`sf -serve`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ConfigSiegfried {
    #[serde(alias = "Enabled")]
    pub enabled: bool,
    #[serde(alias = "Address", alias = "address")]
    pub address: String,
    #[serde(alias = "Timeout", alias = "timeout")]
    pub timeout: String,
    #[serde(alias = "Archive", alias = "archive")]
    pub archive: bool,
    #[serde(alias = "Online", alias = "online")]
    pub online: bool,
    #[serde(alias = "Signature", alias = "signature")]
    pub signature: String,
    #[serde(alias = "MimeMap", alias = "mimemap")]
    pub mime_map: BTreeMap<String, String>,
    #[serde(alias = "TypeMap", alias = "typemap")]
    pub type_map: BTreeMap<String, TypeSubtype>,
    #[serde(alias = "StreamSize", alias = "streamsize")]
    pub stream_size: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ConfigXmlFormat {
    #[serde(alias = "Element")]
    pub element: String,
    #[serde(alias = "Regexp")]
    pub regexp: bool,
    #[serde(alias = "Attributes")]
    pub attributes: BTreeMap<String, String>,
    #[serde(alias = "Pronom")]
    pub pronom: String,
    #[serde(alias = "Mime")]
    pub mime: String,
    #[serde(alias = "Type")]
    pub file_type: String,
    #[serde(alias = "Subtype")]
    pub subtype: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ConfigXml {
    #[serde(alias = "Enabled")]
    pub enabled: bool,
    #[serde(alias = "Format")]
    pub format: BTreeMap<String, ConfigXmlFormat>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ConfigJsonFormat {
    #[serde(alias = "MandatoryFields", alias = "mandatoryfields")]
    pub mandatory_fields: Vec<String>,
    #[serde(alias = "OptionalFields", alias = "optionalfields")]
    pub optional_fields: Vec<String>,
    #[serde(alias = "NumOptionals", alias = "numoptionals")]
    pub num_optionals: usize,
    #[serde(alias = "Pronom")]
    pub pronom: String,
    #[serde(alias = "Mime")]
    pub mime: String,
    #[serde(alias = "Type")]
    pub file_type: String,
    #[serde(alias = "Subtype")]
    pub subtype: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ConfigJson {
    #[serde(alias = "Enabled")]
    pub enabled: bool,
    #[serde(alias = "Format")]
    pub format: BTreeMap<String, ConfigJsonFormat>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct FfmpegMime {
    #[serde(alias = "Video")]
    pub video: bool,
    #[serde(alias = "Audio")]
    pub audio: bool,
    #[serde(alias = "Format")]
    pub format: String,
    #[serde(alias = "Mime")]
    pub mime: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ConfigFfmpeg {
    #[serde(alias = "Enabled")]
    pub enabled: bool,
    #[serde(alias = "FFProbe", alias = "ffprobe")]
    pub ffprobe: String,
    #[serde(alias = "Wsl")]
    pub wsl: bool,
    #[serde(alias = "Timeout")]
    pub timeout: String,
    #[serde(alias = "Online")]
    pub online: bool,
    #[serde(alias = "Mime")]
    pub mime: Vec<FfmpegMime>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ConfigImageMagick {
    #[serde(alias = "Enabled")]
    pub enabled: bool,
    #[serde(alias = "Identify")]
    pub identify: String,
    #[serde(alias = "Convert")]
    pub convert: String,
    #[serde(alias = "Wsl")]
    pub wsl: bool,
    #[serde(alias = "Timeout")]
    pub timeout: String,
    #[serde(alias = "Online")]
    pub online: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ConfigTika {
    #[serde(alias = "Enabled")]
    pub enabled: bool,
    #[serde(alias = "AddressMeta", alias = "addressMeta", alias = "addressmeta")]
    pub address_meta: String,
    #[serde(
        alias = "AddressFulltext",
        alias = "addressFulltext",
        alias = "addressfulltext"
    )]
    pub address_fulltext: String,
    #[serde(alias = "Timeout")]
    pub timeout: String,
    #[serde(
        alias = "RegexpMimeFulltext",
        alias = "regexpMimeFulltext",
        alias = "regexpmimefulltext"
    )]
    pub regexp_mime_fulltext: String,
    #[serde(
        alias = "RegexpMimeFulltextNot",
        alias = "regexpMimeFulltextNot",
        alias = "regexpmimefulltextnot"
    )]
    pub regexp_mime_fulltext_not: String,
    #[serde(
        alias = "RegexpMimeMeta",
        alias = "regexpMimeMeta",
        alias = "regexpmimemeta"
    )]
    pub regexp_mime_meta: String,
    #[serde(
        alias = "RegexpMimeMetaNot",
        alias = "regexpMimeMetaNot",
        alias = "regexpmimemetanot"
    )]
    pub regexp_mime_meta_not: String,
    #[serde(alias = "Online")]
    pub online: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ConfigClamAv {
    #[serde(alias = "Enabled")]
    pub enabled: bool,
    #[serde(alias = "Timeout")]
    pub timeout: String,
    #[serde(alias = "ClamScan", alias = "clamscan")]
    pub clam_scan: String,
    #[serde(alias = "Wsl")]
    pub wsl: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ConfigYaraX {
    #[serde(alias = "Enabled")]
    pub enabled: bool,
    #[serde(alias = "RulesFiles", alias = "rulesfiles")]
    pub rules_files: Vec<String>,
    #[serde(alias = "Compiled")]
    pub compiled: bool,
    #[serde(alias = "FastScan", alias = "fastscan")]
    pub fast_scan: bool,
    #[serde(alias = "Timeout")]
    pub timeout: String,
    #[serde(alias = "MaxMatchesPerPattern", alias = "maxmatchesperpattern")]
    pub max_matches_per_pattern: usize,
    #[serde(alias = "StreamSize", alias = "streamsize")]
    pub stream_size: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ConfigExternalAction {
    #[serde(alias = "Name")]
    pub name: String,
    #[serde(alias = "Address")]
    pub address: String,
    #[serde(alias = "Mimetype", alias = "MimeType")]
    pub mimetype: String,
    #[serde(alias = "ActionCapabilities", alias = "actioncapabilities")]
    pub action_capabilities: Vec<String>,
    #[serde(alias = "CallType", alias = "calltype")]
    pub call_type: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ConfigFileMap {
    #[serde(alias = "Alias")]
    pub alias: String,
    #[serde(alias = "Folder")]
    pub folder: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ConfigNsrl {
    #[serde(alias = "Enabled")]
    pub enabled: bool,
    #[serde(alias = "Badger")]
    pub badger: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ConfigMimeWeight {
    #[serde(alias = "Regexp")]
    pub regexp: String,
    #[serde(alias = "Weight")]
    pub weight: i32,
}

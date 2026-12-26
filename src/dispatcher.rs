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

//! Concurrent pipeline dispatcher for streaming and local-file analysis.
//!
//! [`ActionDispatcher`] sniffs the first `8 KiB` of an input to determine an initial MIME type,
//! selects matching [`Action`]s, runs them in parallel using scoped worker threads, isolates
//! per-action errors inside [`ResultV2::errors`], and selects the highest-weighted MIME type
//! via configured [`MimeWeight`] rules.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use std::sync::{mpsc, Arc};

use regex::Regex;

use crate::action::{Action, MimeWeight};
use crate::actions::{
    ActionChecksum, ActionClamAv, ActionExternal, ActionFfprobe, ActionIdentify, ActionJson,
    ActionNsrl, ActionSiegfried, ActionTika, ActionXml, ActionYaraX,
};
use crate::config::{
    Config, NAME_CHECKSUM, NAME_CLAMAV, NAME_FFPROBE, NAME_FULLTEXT, NAME_IDENTIFY, NAME_JSON,
    NAME_NSRL, NAME_SIEGFRIED, NAME_TIKA, NAME_XML, NAME_YARAX,
};
use crate::error::Result;
use crate::result::ResultV2;

const SNIFF_SIZE: usize = 8192;
const CHANNEL_CAPACITY: usize = 16;

/// Coordinates MIME sniffing, parallel fan-out streaming, and result merging across `Action`s.
pub struct ActionDispatcher {
    actions: Vec<Arc<dyn Action>>,
    mime_weights: Vec<MimeWeight>,
}

impl Default for ActionDispatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl ActionDispatcher {
    /// Creates an empty dispatcher with no registered actions or MIME weights.
    pub fn new() -> Self {
        Self {
            actions: Vec::new(),
            mime_weights: Vec::new(),
        }
    }

    /// Builds a dispatcher from a [`Config`], registering all enabled actions and MIME rules.
    pub fn from_config(cfg: &Config) -> Result<Self> {
        let mut dispatcher = Self::new();

        for rule in cfg.mime_relevance.values() {
            if !rule.regexp.is_empty() {
                dispatcher.add_mime_weight(Regex::new(&rule.regexp)?, rule.weight);
            }
        }

        if cfg.checksum.enabled {
            let name = if cfg.checksum.name.is_empty() {
                NAME_CHECKSUM
            } else {
                &cfg.checksum.name
            };
            dispatcher.register(Arc::new(ActionChecksum::new(
                name,
                cfg.checksum.digest.clone(),
            )?));
        }

        if cfg.json.enabled {
            dispatcher.register(Arc::new(ActionJson::new(NAME_JSON, cfg.json.format.clone())));
        }

        if cfg.xml.enabled {
            dispatcher.register(Arc::new(ActionXml::new(NAME_XML, cfg.xml.format.clone())?));
        }

        if cfg.siegfried.enabled {
            dispatcher.register(Arc::new(ActionSiegfried::from_config(
                NAME_SIEGFRIED,
                &cfg.siegfried,
            )));
        }

        if cfg.ffmpeg.enabled {
            dispatcher.register(Arc::new(ActionFfprobe::from_config(
                NAME_FFPROBE,
                &cfg.ffmpeg,
            )));
        }

        if cfg.image_magick.enabled {
            dispatcher.register(Arc::new(ActionIdentify::from_config(
                NAME_IDENTIFY,
                &cfg.image_magick,
            )));
        }

        if cfg.tika.enabled {
            if !cfg.tika.address_meta.trim().is_empty() {
                dispatcher.register(Arc::new(ActionTika::new(
                    NAME_TIKA,
                    &cfg.tika.address_meta,
                    &cfg.tika.timeout,
                    &cfg.tika.regexp_mime_meta,
                    &cfg.tika.regexp_mime_meta_not,
                    None,
                    cfg.tika.online,
                )?));
            }
            if !cfg.tika.address_fulltext.trim().is_empty() {
                dispatcher.register(Arc::new(ActionTika::new(
                    NAME_FULLTEXT,
                    &cfg.tika.address_fulltext,
                    &cfg.tika.timeout,
                    &cfg.tika.regexp_mime_fulltext,
                    &cfg.tika.regexp_mime_fulltext_not,
                    Some("X-TIKA:content".to_string()),
                    cfg.tika.online,
                )?));
            }
        }

        if cfg.clamav.enabled {
            dispatcher.register(Arc::new(ActionClamAv::from_config(
                NAME_CLAMAV,
                &cfg.clamav,
            )));
        }

        if cfg.yara_x.enabled {
            dispatcher.register(Arc::new(ActionYaraX::from_config(NAME_YARAX, &cfg.yara_x)?));
        }

        if cfg.nsrl.enabled {
            dispatcher.register(Arc::new(ActionNsrl::from_config(NAME_NSRL, &cfg.nsrl)));
        }

        for ext in &cfg.external {
            dispatcher.register(Arc::new(ActionExternal::from_config(ext)?));
        }

        Ok(dispatcher)
    }

    /// Registers an action to be considered during dispatch.
    pub fn register(&mut self, action: Arc<dyn Action>) {
        self.actions.push(action);
    }

    /// Appends a compiled MIME relevance rule used when selecting [`ResultV2::mimetype`].
    pub fn add_mime_weight(&mut self, regex: Regex, weight: i32) {
        self.mime_weights.push(MimeWeight { regex, weight });
    }

    /// Returns the names of all currently registered actions in registration order.
    pub fn action_names(&self) -> Vec<&str> {
        self.actions.iter().map(|a| a.name()).collect()
    }

    fn select_actions(&self, content_type: &str, filename: &str, filter: Option<&[String]>) -> Vec<Arc<dyn Action>> {
        self.actions
            .iter()
            .filter(|action| {
                let allowed = match filter {
                    Some(names) if !names.is_empty() => names
                        .iter()
                        .any(|n| n.eq_ignore_ascii_case(action.name())),
                    _ => true,
                };
                allowed && action.can_handle(content_type, filename)
            })
            .cloned()
            .collect()
    }

    /// Streams input bytes once to all matching actions in parallel.
    ///
    /// Reads up to 8 KiB upfront for initial MIME sniffing, spawns one scoped worker thread per
    /// matching action connected via a bounded `sync_channel(16)`, and fans out subsequent
    /// 64 KiB chunks. Receivers dropped early (e.g. after an XML root match) are pruned cleanly.
    pub fn stream(
        &self,
        reader: &mut dyn Read,
        filename: &str,
        filter: Option<&[String]>,
    ) -> Result<ResultV2> {
        let mut head = vec![0u8; SNIFF_SIZE];
        let mut head_len = 0usize;
        while head_len < SNIFF_SIZE {
            let n = reader.read(&mut head[head_len..])?;
            if n == 0 {
                break;
            }
            head_len += n;
        }
        head.truncate(head_len);

        let content_type = sniff_mime(&head, filename);
        let selected = self.select_actions(&content_type, filename, filter);

        let mut merged = ResultV2::new();
        if !content_type.is_empty() {
            merged.mimetypes.push(content_type.clone());
        }

        if selected.is_empty() {
            let mut total = head_len as u64;
            total += io::copy(reader, &mut io::sink())?;
            merged.size = total;
            self.finalize_result(&mut merged);
            return Ok(merged);
        }

        let mut total_size = head_len as u64;
        let action_results: Vec<(String, Result<Option<ResultV2>>)> = std::thread::scope(|scope| {
            let mut senders = Vec::with_capacity(selected.len());
            let mut handles = Vec::with_capacity(selected.len());

            for action in &selected {
                let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(CHANNEL_CAPACITY);
                senders.push(tx);
                let ct = content_type.clone();
                let fname = filename.to_string();
                let action = Arc::clone(action);
                let handle = scope.spawn(move || {
                    let mut chan_reader = ChannelReader {
                        rx,
                        current: Vec::new(),
                        pos: 0,
                    };
                    let res = action.stream(&ct, &mut chan_reader, &fname);
                    (action.name().to_string(), res)
                });
                handles.push(handle);
            }

            if !head.is_empty() {
                senders.retain(|tx| tx.send(head.clone()).is_ok());
            }

            let mut buf = vec![0u8; 64 * 1024];
            loop {
                let n = match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) => {
                        merged.errors.insert("dispatcher".to_string(), e.to_string());
                        break;
                    }
                };
                total_size += n as u64;
                if !senders.is_empty() {
                    let chunk = buf[..n].to_vec();
                    let last = senders.len() - 1;
                    let mut alive = Vec::with_capacity(senders.len());
                    for (idx, tx) in senders.drain(..).enumerate() {
                        let data = if idx == last {
                            chunk.clone()
                        } else {
                            chunk.clone()
                        };
                        if tx.send(data).is_ok() {
                            alive.push(tx);
                        }
                    }
                    senders = alive;
                }
            }
            drop(senders);

            handles
                .into_iter()
                .filter_map(|h| h.join().ok())
                .collect()
        });

        merged.size = total_size;
        self.merge_action_results(&mut merged, action_results);
        Ok(merged)
    }

    /// Runs matching actions concurrently directly against a local file path.
    ///
    /// This allows `ActionSiegfried` to use `GET /identify/{path}?format=json` without
    /// uploading the file over HTTP and lets `ActionFfprobe` seek on container formats.
    pub fn do_file(&self, path: &Path, filter: Option<&[String]>) -> Result<ResultV2> {
        let mut file = File::open(path)?;
        let size = file.metadata()?.len();
        let mut head = vec![0u8; SNIFF_SIZE];
        let mut head_len = 0usize;
        while head_len < SNIFF_SIZE {
            let n = file.read(&mut head[head_len..])?;
            if n == 0 {
                break;
            }
            head_len += n;
        }
        head.truncate(head_len);
        drop(file);

        let filename = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        let content_type = sniff_mime(&head, filename);
        let selected = self.select_actions(&content_type, filename, filter);

        let mut merged = ResultV2::new();
        merged.size = size;
        if !content_type.is_empty() {
            merged.mimetypes.push(content_type);
        }

        let action_results: Vec<(String, Result<Option<ResultV2>>)> = std::thread::scope(|scope| {
            let handles: Vec<_> = selected
                .iter()
                .map(|action| {
                    let action = Arc::clone(action);
                    let path = path.to_path_buf();
                    scope.spawn(move || {
                        let res = action.do_file(&path);
                        (action.name().to_string(), res)
                    })
                })
                .collect();

            handles
                .into_iter()
                .filter_map(|h| h.join().ok())
                .collect()
        });

        self.merge_action_results(&mut merged, action_results);
        Ok(merged)
    }

    fn merge_action_results(
        &self,
        merged: &mut ResultV2,
        results: Vec<(String, Result<Option<ResultV2>>)>,
    ) {
        let mut errors = BTreeMap::new();
        for (name, res) in results {
            match res {
                Ok(Some(r)) => merged.merge(r),
                Ok(None) => {}
                Err(e) => {
                    errors.insert(name, e.to_string());
                }
            }
        }
        merged.errors.extend(errors);
        self.finalize_result(merged);
    }

    fn finalize_result(&self, result: &mut ResultV2) {
        result.mimetypes.retain(|m| !m.trim().is_empty());
        result.mimetypes.sort();
        result.mimetypes.dedup();

        result.pronoms.retain(|p| !p.trim().is_empty());
        result.pronoms.sort();
        result.pronoms.dedup();

        if !result.mimetypes.is_empty() {
            let best = result
                .mimetypes
                .iter()
                .max_by_key(|mime| self.mime_weight(mime))
                .cloned()
                .unwrap_or_default();
            result.mimetype = best;
        }
        if result.pronom.is_empty() {
            if let Some(first) = result.pronoms.first() {
                result.pronom = first.clone();
            }
        }
    }

    fn mime_weight(&self, mime: &str) -> i32 {
        let mut weight = 100i32;
        for rule in &self.mime_weights {
            if rule.regex.is_match(mime) {
                weight = rule.weight;
            }
        }
        weight
    }
}

/// Determines an initial MIME type from the leading bytes (magic bytes via `infer`, file
/// extension fallback for `.xml`/`.json`, XML declaration, JSON leading delimiter, UTF-8 check,
/// and finally `application/octet-stream`).
fn sniff_mime(head: &[u8], filename: &str) -> String {
    if let Some(kind) = infer::get(head) {
        return kind.mime_type().to_string();
    }
    if let Some(ext) = Path::new(filename).extension().and_then(|e| e.to_str()) {
        if ext.eq_ignore_ascii_case("xml") {
            return "application/xml".to_string();
        }
        if ext.eq_ignore_ascii_case("json") {
            return "application/json".to_string();
        }
    }
    if head.starts_with(b"<?xml") {
        return "application/xml".to_string();
    }
    let trimmed = head
        .iter()
        .copied()
        .find(|b| !b.is_ascii_whitespace());
    if matches!(trimmed, Some(b'{') | Some(b'[')) {
        return "application/json".to_string();
    }
    if !head.is_empty() && std::str::from_utf8(head).is_ok() {
        return "text/plain".to_string();
    }
    "application/octet-stream".to_string()
}

/// Adapts an `mpsc::Receiver<Vec<u8>>` into a blocking [`Read`] stream for worker threads.
struct ChannelReader {
    rx: mpsc::Receiver<Vec<u8>>,
    current: Vec<u8>,
    pos: usize,
}

impl Read for ChannelReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.pos >= self.current.len() {
            match self.rx.recv() {
                Ok(chunk) => {
                    self.current = chunk;
                    self.pos = 0;
                }
                Err(_) => return Ok(0),
            }
        }
        let available = &self.current[self.pos..];
        let to_copy = available.len().min(buf.len());
        buf[..to_copy].copy_from_slice(&available[..to_copy]);
        self.pos += to_copy;
        Ok(to_copy)
    }
}

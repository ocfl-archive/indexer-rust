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

//! Streaming XML element and attribute signature matcher ([`ActionXml`]).

use std::collections::BTreeMap;
use std::io::{BufReader, Read};
use std::path::Path;

use quick_xml::events::Event;
use quick_xml::Reader;
use regex::Regex;

use crate::action::{Action, ActionCapability};
use crate::config::{ConfigXmlFormat, NAME_XML};
use crate::error::Result;
use crate::result::ResultV2;

struct CompiledXmlFormat {
    element: String,
    use_regexp: bool,
    attributes: BTreeMap<String, String>,
    regexps: BTreeMap<String, Regex>,
    pronom: String,
    mime: String,
    file_type: String,
    subtype: String,
}

/// Streaming XML signature matcher comparing root/target elements and attributes.
pub struct ActionXml {
    name: String,
    formats: BTreeMap<String, CompiledXmlFormat>,
}

impl ActionXml {
    /// Compiles `[XML.Format.*]` signature rules into a streaming XML matcher.
    ///
    /// Returns [`crate::IndexerError::Regex`] if any rule with `regexp = true` contains an
    /// invalid regular expression.
    pub fn new(name: impl Into<String>, formats: BTreeMap<String, ConfigXmlFormat>) -> Result<Self> {
        let name = name.into();
        let name = if name.is_empty() {
            NAME_XML.to_string()
        } else {
            name
        };

        let mut compiled = BTreeMap::new();
        for (key, value) in formats {
            let element = if value.element.is_empty() {
                key.to_ascii_lowercase()
            } else {
                value.element.to_ascii_lowercase()
            };
            let mut attributes = BTreeMap::new();
            let mut regexps = BTreeMap::new();
            for (attr, val) in value.attributes {
                let attr_lc = attr.to_ascii_lowercase();
                if value.regexp {
                    let re = Regex::new(&val)?;
                    regexps.insert(attr_lc.clone(), re);
                }
                attributes.insert(attr_lc, val);
            }
            compiled.insert(
                key,
                CompiledXmlFormat {
                    element,
                    use_regexp: value.regexp,
                    attributes,
                    regexps,
                    pronom: value.pronom,
                    mime: value.mime,
                    file_type: value.file_type,
                    subtype: value.subtype,
                },
            );
        }

        Ok(Self {
            name,
            formats: compiled,
        })
    }
}

impl Action for ActionXml {
    fn stream(
        &self,
        _content_type: &str,
        reader: &mut dyn Read,
        _filename: &str,
    ) -> Result<Option<ResultV2>> {
        let mut xml_reader = Reader::from_reader(BufReader::with_capacity(16 * 1024, reader));
        xml_reader.config_mut().trim_text(true);

        let mut buf = Vec::with_capacity(4096);
        let mut result = ResultV2::new();
        result.mimetypes.push("application/xml".to_string());
        result.mimetype = "application/xml".to_string();

        let mut matched = false;
        loop {
            match xml_reader.read_event_into(&mut buf) {
                Ok(Event::Start(ref e)) | Ok(Event::Empty(ref e)) => {
                    let elem_name = String::from_utf8_lossy(e.name().as_ref()).to_ascii_lowercase();
                    let candidates: Vec<&CompiledXmlFormat> = self
                        .formats
                        .values()
                        .filter(|f| f.element == elem_name)
                        .collect();

                    if !candidates.is_empty() {
                        let mut attrs = Vec::new();
                        for attr in e.attributes().flatten() {
                            let k =
                                String::from_utf8_lossy(attr.key.as_ref()).to_ascii_lowercase();
                            let v = attr
                                .unescape_value()
                                .map(|s| s.into_owned())
                                .unwrap_or_else(|_| {
                                    String::from_utf8_lossy(&attr.value).into_owned()
                                });
                            attrs.push((k, v));
                        }

                        'outer: for format in candidates {
                            for (attr_k, attr_v) in &attrs {
                                let Some(expected) = format.attributes.get(attr_k) else {
                                    continue;
                                };
                                let is_match = if format.use_regexp {
                                    format
                                        .regexps
                                        .get(attr_k)
                                        .is_some_and(|re| re.is_match(attr_v))
                                } else {
                                    attr_v == expected
                                };
                                if is_match {
                                    result.file_type = format.file_type.clone();
                                    result.subtype = format.subtype.clone();
                                    if !format.mime.is_empty() {
                                        result.mimetypes.push(format.mime.clone());
                                        result.mimetype = format.mime.clone();
                                    }
                                    if !format.pronom.is_empty() {
                                        result.pronoms = vec![format.pronom.clone()];
                                        result.pronom = format.pronom.clone();
                                    }
                                    let mut meta = BTreeMap::new();
                                    meta.insert("element".to_string(), elem_name.clone());
                                    meta.insert(
                                        "attribute".to_string(),
                                        format!("{attr_k}={attr_v}"),
                                    );
                                    result.set_metadata(&self.name, meta);
                                    matched = true;
                                    break 'outer;
                                }
                            }
                        }
                    }

                    if matched {
                        break;
                    }
                }
                Ok(Event::Eof) => break,
                Err(_) => break,
                _ => {}
            }
            buf.clear();
        }

        if !matched && result.mimetypes.len() == 1 {
            // Only return XML result if we actually matched a format or the input looked like XML.
            return Ok(None);
        }
        Ok(Some(result))
    }

    fn can_handle(&self, content_type: &str, filename: &str) -> bool {
        if Path::new(filename)
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("xml"))
        {
            return true;
        }
        let media_type = content_type
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        matches!(
            media_type.as_str(),
            "application/xml" | "text/xml" | "text/plain"
        )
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

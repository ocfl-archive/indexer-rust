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

//! Single-pass cryptographic digest calculation action ([`ActionChecksum`]).

use std::collections::BTreeMap;
use std::io::Read;

use blake2::{Blake2b512, Blake2s256};
use digest::DynDigest;
use md5::Md5;
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use sha3::{Sha3_256, Sha3_512};

use crate::action::{Action, ActionCapability};
use crate::config::NAME_CHECKSUM;
use crate::error::{IndexerError, Result};
use crate::result::ResultV2;

/// Computes one or more cryptographic digests concurrently over a single stream pass.
pub struct ActionChecksum {
    name: String,
    digests: Vec<String>,
}

impl ActionChecksum {
    /// Creates a checksum action for the given digest algorithm names.
    ///
    /// Algorithm names are trimmed and lowercased. Returns
    /// [`IndexerError::UnsupportedDigest`] immediately if any configured digest is unknown.
    pub fn new(name: impl Into<String>, digests: Vec<String>) -> Result<Self> {
        let name = name.into();
        let name = if name.is_empty() {
            NAME_CHECKSUM.to_string()
        } else {
            name
        };
        let normalized: Vec<String> = digests
            .into_iter()
            .map(|d| d.trim().to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        for alg in &normalized {
            // Validate upfront that every configured digest is supported.
            let _ = make_hasher(alg)?;
        }
        Ok(Self {
            name,
            digests: normalized,
        })
    }
}

fn make_hasher(alg: &str) -> Result<Box<dyn DynDigest>> {
    let hasher: Box<dyn DynDigest> = match alg {
        "md5" => Box::new(Md5::new()),
        "sha1" | "sha-1" => Box::new(Sha1::new()),
        "sha256" | "sha-256" => Box::new(Sha256::new()),
        "sha512" | "sha-512" => Box::new(Sha512::new()),
        "sha3-256" | "sha3_256" => Box::new(Sha3_256::new()),
        "sha3-512" | "sha3_512" => Box::new(Sha3_512::new()),
        "blake2b" | "blake2b-512" | "blake2b512" => Box::new(Blake2b512::new()),
        "blake2s" | "blake2s-256" | "blake2s256" => Box::new(Blake2s256::new()),
        other => return Err(IndexerError::UnsupportedDigest(other.to_string())),
    };
    Ok(hasher)
}

use digest::Digest;

impl Action for ActionChecksum {
    fn stream(
        &self,
        _content_type: &str,
        reader: &mut dyn Read,
        _filename: &str,
    ) -> Result<Option<ResultV2>> {
        if self.digests.is_empty() {
            return Ok(None);
        }

        let mut hashers: Vec<(&str, Box<dyn DynDigest>)> = Vec::with_capacity(self.digests.len());
        for alg in &self.digests {
            hashers.push((alg.as_str(), make_hasher(alg)?));
        }

        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            let chunk = &buf[..n];
            for (_, hasher) in &mut hashers {
                hasher.update(chunk);
            }
        }

        let mut checksums = BTreeMap::new();
        for (alg, hasher) in hashers {
            let bytes = hasher.finalize();
            checksums.insert(alg.to_string(), hex::encode(bytes));
        }

        let mut result = ResultV2::new();
        result.set_metadata(&self.name, &checksums);
        result.checksum = checksums;
        Ok(Some(result))
    }

    fn can_handle(&self, _content_type: &str, _filename: &str) -> bool {
        true
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn caps(&self) -> ActionCapability {
        ActionCapability::STREAM | ActionCapability::FILE
    }

    fn weight(&self) -> u32 {
        10
    }
}

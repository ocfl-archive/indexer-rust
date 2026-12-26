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

//! Command-line interface (`identify`) for the `indexer` engine.
//!
//! Reads a local file or `stdin` (`--in -`), executes all matching configured actions via
//! [`indexer::ActionDispatcher`], and writes the merged [`indexer::ResultV2`] as pretty-printed
//! JSON to `stdout`.

use std::io;
use std::path::PathBuf;

use clap::Parser;
use indexer::{ActionDispatcher, Config};

#[derive(Debug, Parser)]
#[command(
    name = "identify",
    about = "Streaming file format identification, checksumming, and metadata extraction"
)]
struct Args {
    /// Path to TOML configuration file (uses embedded default.toml if omitted)
    #[arg(long = "cfg")]
    config: Option<PathBuf>,

    /// Input file path, or '-' to read from stdin
    #[arg(long = "in")]
    input: String,

    /// Optional comma-separated list of action names to execute
    #[arg(long = "actions", value_delimiter = ',')]
    actions: Option<Vec<String>>,

    /// Override Siegfried server address (e.g. http://localhost:5138)
    #[arg(long = "siegfried-url")]
    siegfried_url: Option<String>,

    /// Force streaming mode (POST multipart to sf -serve) even for local files
    #[arg(long = "stream")]
    stream: bool,

    /// Filename hint used when reading from stdin
    #[arg(long = "name", default_value = "stdin")]
    name: String,
}

fn main() {
    let args = Args::parse();

    let mut cfg = match args.config {
        Some(path) => Config::from_file(path),
        None => Config::default_embedded(),
    }
    .unwrap_or_else(|e| {
        eprintln!("error loading config: {e}");
        std::process::exit(1);
    });

    if let Some(url) = args.siegfried_url {
        cfg.siegfried.address = url;
        cfg.siegfried.enabled = true;
    }

    let dispatcher = ActionDispatcher::from_config(&cfg).unwrap_or_else(|e| {
        eprintln!("error initializing dispatcher: {e}");
        std::process::exit(1);
    });

    let filter = args.actions.as_deref();
    let result = if args.input == "-" {
        let mut stdin = io::stdin().lock();
        dispatcher.stream(&mut stdin, &args.name, filter)
    } else if args.stream {
        let path = PathBuf::from(&args.input);
        let filename = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&args.name)
            .to_string();
        let mut file = match std::fs::File::open(&path) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("cannot open '{}': {e}", args.input);
                std::process::exit(1);
            }
        };
        dispatcher.stream(&mut file, &filename, filter)
    } else {
        dispatcher.do_file(&PathBuf::from(&args.input), filter)
    };

    match result {
        Ok(res) => match serde_json::to_string_pretty(&res) {
            Ok(json) => println!("{json}"),
            Err(e) => {
                eprintln!("error serializing result: {e}");
                std::process::exit(1);
            }
        },
        Err(e) => {
            eprintln!("error identifying '{}': {e}", args.input);
            std::process::exit(1);
        }
    }
}

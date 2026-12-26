# indexer-rust

High-performance streaming file format identification, cryptographic checksumming, and metadata extraction engine written in Rust, ported from [`ocfl-archive/indexer`](https://github.com/ocfl-archive/indexer).

`indexer-rust` provides both:

- A Rust **library crate** (`indexer`) for embedding format identification pipelines in applications.
- A **CLI binary** (`identify`) for analyzing local files or standard input and emitting structured `ResultV2` JSON.

## Features

- **Single-pass parallel streaming**: Reads an input stream once, sniffs the initial 8 KiB for MIME detection, and fans chunks out concurrently to all matching actions via bounded channels.
- **Direct local file mode**: Allows path-aware actions (such as Siegfried `GET /identify/{path}`, `ffprobe`, ImageMagick, ClamAV, and YARA-X) to inspect files on disk without buffering or HTTP upload overhead.
- **Go-compatible TOML configuration**: Supports both `CamelCase` (Go `ocfl-archive/indexer`) and `lowercase` field names via `serde` aliases, with an embedded `data/default.toml` fallback.
- **Unified `ResultV2` output**: Merges MIME types, PRONOM IDs, checksums, media dimensions, duration, file type/subtype, structured action metadata, and per-action errors into a single JSON schema.
- **Configurable MIME relevance ranking**: Resolves conflicting MIME types across actions using regex-based `[MimeRelevance]` weights.
- **Partial-failure isolation**: Errors from individual actions are recorded in `ResultV2.errors` instead of aborting the remaining pipeline.

## Architecture Overview

```mermaid
flowchart LR
    subgraph Inputs["Input Sources"]
        File["Local File Path"]
        Stdin["stdin / Read Stream"]
    end

    subgraph Core["indexer Core"]
        Cfg["Config (TOML)"]
        Disp["ActionDispatcher"]
        Sniff["MIME Sniffer\n(first 8 KiB)"]
        Select["Action Selector\n(filter + can_handle)"]
        Merge["Result Merger &\nMimeRelevance Ranking"]
    end

    subgraph Actions["Registered Actions"]
        InProc["In-process\nchecksum · xml · json · yarax"]
        Http["HTTP Services\nsiegfried · tika · fulltext · external"]
        Cli["External Binaries\nffprobe · identify · clamav"]
        Stub["Placeholder\nnsrl"]
    end

    Out["ResultV2 (JSON)"]

    Cfg --> Disp
    File --> Sniff
    Stdin --> Sniff
    Sniff --> Select
    Select --> InProc
    Select --> Http
    Select --> Cli
    Select --> Stub
    InProc --> Merge
    Http --> Merge
    Cli --> Merge
    Stub --> Merge
    Merge --> Out
```

See [`docs/architecture.md`](docs/architecture.md) for sequence diagrams of the streaming and file execution paths.

## Built-in Actions

| Action name | Struct | Stream | File | External dependency | Enabled in `default.toml` |
|---|---|---|---|---|---|
| `checksum` | `ActionChecksum` | Yes | Yes | None (native Rust) | No |
| `siegfried` | `ActionSiegfried` | Yes (POST multipart) | Yes (GET path) | `sf -serve` HTTP server | Yes (`http://localhost:5138`) |
| `xml` | `ActionXml` | Yes | Yes | None (`quick-xml`) | Yes |
| `json` | `ActionJson` | Yes | Yes | None (`serde_json`) | Yes |
| `yarax` | `ActionYaraX` | Yes (size-capped) | Yes | None (native `yara-x`) | No |
| `ffprobe` | `ActionFfprobe` | Yes (stdin pipe) | Yes | `ffprobe` binary (or WSL) | No |
| `identify` | `ActionIdentify` | Yes (stdin pipe) | Yes | ImageMagick (`magick` / `identify`) | No |
| `tika` | `ActionTika` | Yes (PUT bytes) | Yes (PUT bytes) | Apache Tika HTTP server | No |
| `fulltext` | `ActionTika` | Yes (PUT bytes) | Yes (PUT bytes) | Apache Tika HTTP server | No |
| `clamav` | `ActionClamAv` | No | Yes | `clamscan` binary (or WSL) | No |
| `nsrl` | `ActionNsrl` | No | No (placeholder) | Not implemented in Rust | No |
| *custom* | `ActionExternal` | No | Yes | Configured HTTP microservice | No |

See [`docs/actions.md`](docs/actions.md) for detailed behavior, endpoints, and metadata schemas.

## Quick Start

### Build

```powershell
cargo build --release
```

The CLI executable is built as `identify` (`target/release/identify.exe` on Windows or `target/release/identify` on Unix).

### Run Tests

```powershell
cargo test
```

> **Note:** The live Siegfried integration test (`siegfried_server_mode_live_get_and_post`) automatically skips if `sf` is not found in `PATH`.

### Generate Rust API Documentation

```powershell
cargo doc --no-deps --open
```

## CLI Usage

```text
identify [OPTIONS] --in <INPUT>
```

| Flag | Description | Default |
|---|---|---|
| `--cfg <PATH>` | Path to a TOML configuration file. Uses embedded `data/default.toml` if omitted. | embedded |
| `--in <INPUT>` | Input file path, or `-` to read from `stdin`. | *(required)* |
| `--actions <LIST>` | Comma-separated list of action names to execute (case-insensitive). | all matching |
| `--siegfried-url <URL>` | Override the Siegfried server URL and force-enable the `siegfried` action. | from config |
| `--stream` | Force streaming mode (`POST` multipart to `sf -serve`) even for local files. | `false` |
| `--name <NAME>` | Filename hint used when reading from `stdin` (or when a path has no filename). | `stdin` |

### Examples

Analyze a local file using the embedded default configuration:

```powershell
cargo run --bin identify -- --in path/to/document.pdf
```

Run only specific actions with a custom config file:

```powershell
cargo run --bin identify -- --cfg config.toml --in path/to/archive.zip --actions checksum,siegfried
```

Override the Siegfried server address and force streaming upload:

```powershell
cargo run --bin identify -- --in path/to/document.pdf --siegfried-url http://127.0.0.1:5138 --stream
```

Read from `stdin` with a filename hint (helps extension-based detection for XML/JSON/media):

```powershell
Get-Content -Raw paper.json | cargo run --bin identify -- --in - --name paper.json --actions json
```

## Library Usage

```rust
use std::io::Cursor;
use indexer::{ActionDispatcher, Config};

fn main() -> indexer::Result<()> {
    let mut cfg = Config::default_embedded()?;
    cfg.siegfried.enabled = false;
    cfg.checksum.enabled = true;
    cfg.checksum.digest = vec!["md5".into(), "sha256".into()];

    let dispatcher = ActionDispatcher::from_config(&cfg)?;
    let sample = br#"{"id":"1","type":"article","title":"Hello","author":[],"issued":{}}"#;
    let result = dispatcher.stream(&mut Cursor::new(&sample[..]), "paper.json", None)?;

    println!("{}", serde_json::to_string_pretty(&result)?);
    Ok(())
}
```

## Documentation

- [`docs/architecture.md`](docs/architecture.md) — Core architecture, concurrency model, streaming & file sequence diagrams, MIME ranking, and error handling.
- [`docs/configuration.md`](docs/configuration.md) — Full TOML configuration schema reference and Go compatibility aliases.
- [`docs/actions.md`](docs/actions.md) — Detailed reference for every built-in and external action.
- [`scripts/README.md`](scripts/README.md) — Repository maintenance scripts (license header checks).

## License

Licensed under the Apache License, Version 2.0. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE) for details.

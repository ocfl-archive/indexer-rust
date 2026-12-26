# Architecture

This document describes the internal architecture of `indexer-rust`, its core types, execution paths, concurrency model, and result-merging semantics.

## Core Components

`indexer-rust` is organized around a small set of decoupled abstractions:

- **`Config`** (`src/config.rs`) — Serde-deserializable TOML configuration compatible with Go `ocfl-archive/indexer`.
- **`ActionDispatcher`** (`src/dispatcher.rs`) — Orchestrates initial MIME sniffing, action selection, concurrent execution, result merging, and final MIME/PRONOM selection.
- **`Action`** trait (`src/action.rs`) — Uniform interface implemented by all 11 built-in and external analyzers.
- **`ActionCapability`** (`src/action.rs`) — Bitflags describing the input modes and protocols an action supports (`FILE`, `HTTP`, `HTTPS`, `HEAD`, `STREAM`, plus composite presets).
- **`ResultV2`** (`src/result.rs`) — Unified output record mirroring the Go/Java `ResultV2` JSON schema.
- **`IndexerError`** (`src/error.rs`) — Typed error enum built with `thiserror`, with a crate-wide `Result<T>` alias.

```mermaid
classDiagram
    class ActionDispatcher {
        -actions: Vec~Arc~dyn Action~~
        -mime_weights: Vec~MimeWeight~
        +new() Self
        +from_config(cfg: &Config) Result~Self~
        +register(action: Arc~dyn Action~)
        +add_mime_weight(regex: Regex, weight: i32)
        +action_names() Vec~&str~
        +stream(reader, filename, filter) Result~ResultV2~
        +do_file(path, filter) Result~ResultV2~
    }

    class Action {
        <<trait>>
        +stream(content_type, reader, filename) Result~Option~ResultV2~~
        +do_file(path) Result~Option~ResultV2~~
        +can_handle(content_type, filename) bool
        +name() &str
        +caps() ActionCapability
        +weight() u32
    }

    class ActionCapability {
        <<bitflags>>
        FILE
        HTTP
        HTTPS
        HEAD
        STREAM
        ALL_PROTO
        FILE_HEAD
        FILE_FULL
    }

    class MimeWeight {
        +regex: Regex
        +weight: i32
    }

    class ResultV2 {
        +errors: BTreeMap~String, String~
        +mimetype: String
        +mimetypes: Vec~String~
        +pronom: String
        +pronoms: Vec~String~
        +checksum: BTreeMap~String, String~
        +width: u32
        +height: u32
        +duration: u32
        +size: u64
        +metadata: BTreeMap~String, Value~
        +file_type: String
        +subtype: String
        +set_metadata(key, value)
        +get_metadata(key) Option~&Value~
        +merge(other: ResultV2)
    }

    ActionDispatcher o-- Action : dispatches to
    ActionDispatcher o-- MimeWeight : ranks MIME with
    Action ..> ActionCapability : advertises
    Action ..> ResultV2 : produces
    ActionDispatcher ..> ResultV2 : merges & finalizes
```

## Execution Pipelines

The dispatcher exposes two execution modes: `stream` (single-pass fan-out) and `do_file` (concurrent path-based execution).

### Streaming Mode (`ActionDispatcher::stream`)

In streaming mode, input bytes are read **once** from the source `Read` and fanned out to every matching action in parallel via bounded `std::sync::mpsc::sync_channel` queues (capacity `16`, chunk size `64 KiB`).

```mermaid
sequenceDiagram
    autonumber
    participant Caller as Caller / CLI
    participant Disp as ActionDispatcher
    participant Sniff as sniff_mime()
    participant Thread as Scoped Worker Threads
    participant Act as Action::stream()

    Caller->>Disp: stream(reader, filename, filter)
    Disp->>Disp: Read up to 8 KiB (SNIFF_SIZE) into head buffer
    Disp->>Sniff: sniff_mime(&head, filename)
    Sniff-->>Disp: initial content_type
    Disp->>Disp: select_actions(content_type, filename, filter)

    alt No matching actions
        Disp->>Disp: Drain remaining stream into io::sink() to count total size
        Disp->>Disp: finalize_result(&mut merged)
        Disp-->>Caller: Ok(ResultV2)
    else One or more matching actions
        loop For each selected action
            Disp->>Thread: Spawn worker with ChannelReader (sync_channel(16))
            Thread->>Act: action.stream(&ct, &mut chan_reader, &fname)
        end
        Disp->>Thread: Send head buffer to all channels
        loop Until EOF (64 KiB chunks)
            Disp->>Disp: reader.read(&mut buf) & track total_size
            Disp->>Thread: Send chunk clone to active channels
            Note over Disp,Thread: Dropped/finished receivers are pruned from senders
        end
        Disp->>Thread: Drop all senders (signals EOF)
        Thread-->>Disp: Collect (name, Result<Option<ResultV2>>)
        Disp->>Disp: merge_action_results() + finalize_result()
        Disp-->>Caller: Ok(ResultV2)
    end
```

Key characteristics of streaming mode:

- **Backpressure**: Each worker has a bounded channel of `16` chunks (at `64 KiB` per chunk, roughly `1 MiB` buffered per action). A slow action applies natural backpressure instead of exhausting memory.
- **Early-exit tolerance**: If an action stops reading early (for example `ActionXml` after matching its root element, or `ActionYaraX` after reaching `stream_size`), its receiver is dropped and the dispatcher removes its sender from the fan-out list while continuing to feed the remaining actions and count `total_size`.
- **No temporary files**: In-process actions (`checksum`, `xml`, `json`, `yarax`) operate purely on streamed bytes.

### Local File Mode (`ActionDispatcher::do_file`)

When given a local path without `--stream`, the dispatcher reads only the first `8 KiB` for MIME sniffing, obtains the file size from metadata, closes the handle, and invokes `action.do_file(&path)` concurrently across scoped worker threads.

```mermaid
sequenceDiagram
    autonumber
    participant Caller as Caller / CLI
    participant Disp as ActionDispatcher
    participant FS as Local Filesystem
    participant Thread as Scoped Worker Threads
    participant Act as Action::do_file()

    Caller->>Disp: do_file(path, filter)
    Disp->>FS: Open file, read metadata.len() & first 8 KiB
    Disp->>Disp: Close file handle
    Disp->>Disp: sniff_mime(&head, filename)
    Disp->>Disp: select_actions(content_type, filename, filter)

    loop For each selected action
        Disp->>Thread: Spawn worker with cloned path
        Thread->>Act: action.do_file(&path)
        Note over Act: e.g. Siegfried GET /identify/{path},<br/>ffprobe seeking, clamscan, yarax.scan_file()
    end

    Thread-->>Disp: Collect (name, Result<Option<ResultV2>>)
    Disp->>Disp: merge_action_results() + finalize_result()
    Disp-->>Caller: Ok(ResultV2)
```

Advantages over streaming mode for local files:

- **Zero-copy Siegfried identification**: `ActionSiegfried` sends `GET /identify/{percent_encoded_path}?format=json` so `sf -serve` reads the file directly from disk.
- **Seekable container formats**: `ActionFfprobe` and `ActionIdentify` can seek freely through MP4, MKV, TIFF, or PDF structures.
- **File-only actions enabled**: `ActionClamAv` and `ActionExternal` only support `do_file` and return an error in `stream` mode.

## Initial MIME Sniffing

Before dispatching actions, `sniff_mime(head, filename)` determines an initial content type in the following order:

```mermaid
flowchart TD
    Start(["head (≤ 8 KiB), filename"]) --> Infer{"infer::get(head)\nmagic bytes match?"}
    Infer -- Yes --> ReturnInfer(["Return detected MIME"])
    Infer -- No --> Ext{"Extension is\n.xml or .json?"}
    Ext -- .xml --> XmlMime(["application/xml"])
    Ext -- .json --> JsonMime(["application/json"])
    Ext -- No --> XmlDecl{"Starts with\n&lt;?xml ?"}
    XmlDecl -- Yes --> XmlMime
    XmlDecl -- No --> JsonLead{"First non-whitespace\nbyte is '{' or '['?"}
    JsonLead -- Yes --> JsonMime
    JsonLead -- No --> Utf8{"Non-empty valid\nUTF-8?"}
    Utf8 -- Yes --> Plain(["text/plain"])
    Utf8 -- No --> Octet(["application/octet-stream"])
```

The sniffed MIME type is seeded into `ResultV2.mimetypes` and passed to each action's `can_handle(content_type, filename)`.

## Result Merging & MIME Relevance Ranking

After all worker threads complete, `ActionDispatcher` merges each action's result into the aggregate `ResultV2`:

| Field | Merge behavior |
|---|---|
| `mimetypes` | Appended, sorted, deduplicated |
| `pronoms` | Appended, sorted, deduplicated |
| `checksum` | Map extended (later entries overwrite duplicate algorithm keys) |
| `mimetype` | Overwritten if incoming value is non-empty; **then recalculated** in `finalize_result` using `MimeRelevance` |
| `pronom` | Overwritten if incoming value is non-empty; falls back to first element of `pronoms` if still empty |
| `width`, `height`, `duration`, `size` | Maximum value wins |
| `metadata` | Map extended (each action stores its payload under its own `name` key) |
| `errors` | Map extended with any `Err(e)` returned by workers, keyed by action name |
| `file_type`, `subtype` | Both overwritten together when incoming `file_type` is non-empty |

### `MimeRelevance` Weight Calculation

In `finalize_result`, every deduplicated candidate in `result.mimetypes` is scored:

1. Start with the default weight **`100`**.
2. Iterate over compiled `[MimeRelevance.*]` rules in order (`BTreeMap` key order from TOML).
3. Whenever a rule's regex matches the MIME string, replace `weight` with the rule's `weight` (last match wins).
4. Pick the MIME type with the highest weight as `result.mimetype`.

Because `data/default.toml` rates generic types low (for example `^application/octet-stream` → `1`, `^text/plain` → `3`), more specific identifications from Siegfried, XML, JSON, or ImageMagick automatically win over the initial sniffed fallback.

## Error Handling & Resilience

`ActionDispatcher` distinguishes between **fatal setup errors** and **per-action runtime errors**:

- **Setup errors** (invalid TOML, invalid regex, unsupported checksum digest, missing YARA-X rules file, invalid external `calltype`) return `Err(IndexerError)` from `Config::from_file` or `ActionDispatcher::from_config`.
- **Runtime errors** inside an action's `stream` or `do_file` (unreachable Siegfried/Tika server, missing external binary, `clamscan` exit code > 1, file-only action invoked in streaming mode) are captured into `ResultV2.errors[action_name]` so all other actions still produce complete results.
- **I/O read errors** during `stream` fan-out are recorded under `ResultV2.errors["dispatcher"]` and stop further reading while still finalizing collected worker results.

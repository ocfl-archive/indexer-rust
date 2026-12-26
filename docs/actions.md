# Actions Reference

Every analyzer in `indexer-rust` implements the `Action` trait (`src/action.rs`). This page describes how actions are selected and documents the exact behavior, capabilities, and metadata format of each built-in action.

## Action Selection Flow

```mermaid
flowchart TD
    Start(["Candidate Action"]) --> Filter{"--actions filter\nprovided & non-empty?"}
    Filter -- Yes --> MatchName{"action.name() matches\n(case-insensitive)?"}
    MatchName -- No --> Skip(["Skip Action"])
    MatchName -- Yes --> CanHandle
    Filter -- No --> CanHandle{"action.can_handle(\ncontent_type, filename)"}
    CanHandle -- No --> Skip
    CanHandle -- Yes --> Mode{"Execution Mode"}
    Mode -- stream --> RunStream(["Spawn thread:\naction.stream(ct, ChannelReader, filename)"])
    Mode -- do_file --> RunFile(["Spawn thread:\naction.do_file(path)"])
```

## Summary Matrix

| Action | Name constant | Weight | Capabilities | `can_handle` filter |
|---|---|---|---|---|
| `ActionChecksum` | `NAME_CHECKSUM` (`"checksum"`) | `10` | `STREAM \| FILE` | All files |
| `ActionSiegfried` | `NAME_SIEGFRIED` (`"siegfried"`) | `10` | `FILE_HEAD \| STREAM` (+ `ALL_PROTO` if `online`) | All files |
| `ActionXml` | `NAME_XML` (`"xml"`) | `10` | `FILE_HEAD \| STREAM` | `.xml`, `application/xml`, `text/xml`, `text/plain` |
| `ActionJson` | `NAME_JSON` (`"json"`) | `10` | `FILE_HEAD \| STREAM` | `.json`, `application/json`, `text/plain` |
| `ActionYaraX` | `NAME_YARAX` (`"yarax"`) | `15` | `FILE_HEAD \| STREAM` | All files |
| `ActionFfprobe` | `NAME_FFPROBE` (`"ffprobe"`) | `50` | `FILE_HEAD \| STREAM` (+ `ALL_PROTO` if `online`) | `audio/*`, `video/*`, `application/mp4`, `application/mpeg`, or known media extension |
| `ActionIdentify` | `NAME_IDENTIFY` (`"identify"`) | `50` | `FILE_HEAD \| STREAM` (+ `ALL_PROTO` if `online`) | `image/*`, or known image extension |
| `ActionTika` | `NAME_TIKA` (`"tika"`) / `NAME_FULLTEXT` (`"fulltext"`) | `50` | `FILE_HEAD \| STREAM` (+ `ALL_PROTO` if `online`) | Configured include/exclude MIME regexes |
| `ActionClamAv` | `NAME_CLAMAV` (`"clamav"`) | `100` | `FILE_FULL` | All files (`stream` returns error) |
| `ActionNsrl` | `NAME_NSRL` (`"nsrl"`) | `100` | `FILE` | All files (always returns error) |
| `ActionExternal` | *configured `name`* | `100` | Configured (defaults to `FILE`) | Configured MIME regex (`None` matches all) |

---

## `ActionChecksum` (`src/actions/checksum.rs`)

Computes one or more cryptographic digests simultaneously over a single `64 KiB`-buffered pass. All configured algorithms are validated upfront in `ActionChecksum::new`.

- **Supported digests:** `md5`, `sha1`, `sha256`, `sha512`, `sha3-256`, `sha3-512`, `blake2b` (`blake2b-512`), `blake2s` (`blake2s-256`).
- **Output:** Populates both `ResultV2.checksum` and `ResultV2.metadata[name]` with `{ "<algorithm>": "<hex>" }`. Returns `Ok(None)` if no digests are configured.

## `ActionSiegfried` (`src/actions/siegfried.rs`)

HTTP client for Siegfried running in server mode (`sf -serve`).

- **`do_file`:** Canonicalizes the path (strips Windows `\\?\` verbatim prefix and converts `\` to `/`), percent-encodes it, and sends:
  ```text
  GET {base_url}/identify/{percent_encoded_path}?format=json[&z=true][&sig=...]
  ```
- **`stream`:** Reads up to `stream_size` bytes (`0` = unlimited) and sends `multipart/form-data` (field name `file`) via:
  ```text
  POST {base_url}/identify?format=json[&z=true][&sig=...]
  ```
- **Mapping & output:**
  - Adds non-empty `match.mime` values to `ResultV2.mimetypes`.
  - Adds non-`UNKNOWN` `match.id` values to `ResultV2.pronoms`.
  - Applies `[Siegfried.TypeMap]` and `[Siegfried.MimeMap]` for matched PRONOM IDs.
  - Stores raw `SfMatch[]` entries under `ResultV2.metadata[name]`.
  - Copies any file-level Siegfried error string into `ResultV2.errors[name]`.

## `ActionXml` (`src/actions/xml.rs`)

Streaming XML event parser powered by `quick-xml`.

- Scans `Start` and `Empty` elements incrementally and stops immediately on the first rule match.
- Matches element name (case-insensitive) and **at least one** configured attribute (exact string match or regex when `regexp = true`).
- **Output:** Sets `mimetype`, `mimetypes` (including `application/xml`), `pronom`/`pronoms`, `file_type`, `subtype`, and `metadata[name] = { "element": "...", "attribute": "k=v" }`.
- Returns `Ok(None)` when no configured format matches.

## `ActionJson` (`src/actions/json.rs`)

Identifies JSON-based formats by recursively collecting all lowercased object keys across nested objects and arrays using `serde_json`.

- A rule matches when **all** `mandatory_fields` are present and at least `num_optionals` from `optional_fields` are present.
- **Output:** Sets `mimetype`, `mimetypes`, `pronom`, `pronoms`, `file_type`, `subtype`, and stores the sorted list of discovered keys in `ResultV2.metadata[name]`.
- Returns `Ok(None)` if the input is not valid JSON or matches no configured rule.

## `ActionYaraX` (`src/actions/yarax.rs`)

Native YARA-X rule scanning using the `yara-x` crate (no external binary required).

- **Source mode (`compiled = false`):** Compiles one or more `.yar` files during initialization via `yara_x::Compiler`.
- **Compiled mode (`compiled = true`):** Deserializes a single pre-compiled rules file via `Rules::deserialize`.
- **`stream`:** Buffers up to `stream_size` bytes (default `64 MiB`) and runs `scanner.scan(&buf)`.
- **`do_file`:** Calls `scanner.scan_file(path)` directly on disk.
- **Output:** Sets `ResultV2.metadata[name]` to:
  ```json
  {
    "matched": true,
    "rules": [
      {
        "identifier": "rule_name",
        "namespace": "default",
        "tags": ["tag1"],
        "metadata": { "key": "value" }
      }
    ]
  }
  ```

## `ActionFfprobe` (`src/actions/ffprobe.rs`)

Invokes `ffprobe -i <input> -v quiet -print_format json -show_format -show_streams -show_error`.

- Supports native execution or WSL (`wsl = true`).
- **`stream`** pipes input to `ffprobe -i -`; **`do_file`** passes the local file path so `ffprobe` can seek.
- **Output:** Extracts maximum `width`, `height`, and rounded `duration`, sets `file_type` to `"video"` or `"audio"`, applies configured `[[FFMPEG.Mime]]` rules (matching `video`, `audio`, and `format_name`), and stores the raw `ffprobe` JSON in `ResultV2.metadata[name]`.

## `ActionIdentify` (`src/actions/identify.rs`)

Invokes ImageMagick (`convert`, falling back to `identify`, falling back to `magick`) with `<input> json:-`.

- Supports native execution or WSL (`wsl = true`).
- In `stream` mode, explicitly skips `audio`, `video`, and `pdf` content types.
- **Output:** Computes maximum canvas `width` (`width + x`) and `height` (`height + y`) across frames, collects MIME types, sets `subtype` to the ImageMagick `format` (`file_type` = `"text"` for `PDF`, otherwise `"image"`), and stores `{ "magick": <first item>, "frames": [<geometry>...] }` in `ResultV2.metadata[name]`.

## `ActionTika` (`src/actions/tika.rs`)

HTTP client for Apache Tika Server. Registered as `tika` (when `address_meta` is set) and/or `fulltext` (when `address_fulltext` is set, extracting only `X-TIKA:content`).

- Sends `PUT` with the full payload bytes, `Accept: application/json`, and a sanitized `Content-Disposition: attachment; filename="..."` header.
- **Output:** Stores either the extracted `field` value (`fulltext`) or the full normalized JSON array (`tika`) in `ResultV2.metadata[name]`. Also appends `Content-Type` to `mimetypes` and parses `xmpDM:duration` (floored seconds) into `ResultV2.duration`.

## `ActionClamAv` (`src/actions/clamav.rs`)

Executes `clamscan --no-summary <path>` on local files (or via `wsl` when `wsl = true`).

- **File-only:** `stream` returns an error (`"clamav does not support streaming"`).
- **Exit codes:** `0` = clean, `1` = infected, `> 1` = `IndexerError::ExternalTool`.
- **Output:** Stores `{ "infected": bool, "output": "<stdout>" }` in `ResultV2.metadata[name]`.

## `ActionNsrl` (`src/actions/nsrl.rs`)

Placeholder matching Go's unimplemented `DoV2` for NIST NSRL RDS BadgerDB lookups. Both `stream` and `do_file` return `Err(IndexerError::Other(...))`.

## `ActionExternal` (`src/actions/external.rs`)

Generic HTTP client for user-configured `[[External]]` microservices.

- **File-only:** `stream` returns an error.
- **`EACTURL` (default):** `GET` with the percent-encoded file path substituted into `%s` (or appended to `address`).
- **`EACTJSONPOST`:** `POST` with JSON body `{"filename": "<path>"}`.
- Uses a fixed `30s` HTTP timeout and stores the parsed JSON response under `ResultV2.metadata[name]`.

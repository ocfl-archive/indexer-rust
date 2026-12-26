# Configuration Reference

`indexer-rust` is configured via TOML matching the Go `ocfl-archive/indexer` schema, with `[Siegfried]` adapted for Siegfried HTTP server mode (`sf -serve`).

If `--cfg` is omitted on the CLI (or when calling `Config::default_embedded()`), the crate loads the compiled-in [`data/default.toml`](../data/default.toml).

## Schema Compatibility

Every configuration struct uses `#[serde(default)]` and `#[serde(alias = ...)]`, so both **PascalCase/CamelCase** (Go style) and **lowercase** keys are accepted. Omitted fields fall back to their Rust default value (`false`, `0`, empty string, or empty collection).

Example Go-style lowercase snippet:

```toml
enabled = true
[siegfried]
enabled = true
address = "http://127.0.0.1:5138"
timeout = "10s"
archive = true
streamsize = 1024
```

## Duration Format

Timeout fields use `actions::parse_duration`, which accepts Go-style duration strings:

- `"500ms"` — milliseconds
- `"30s"` or `"1.5s"` — seconds (fractional seconds supported)
- `"2m"` — minutes
- `"1h"` — hours
- `"30"` — bare integer interpreted as seconds
- `""`, `"0"`, `"0s"` — falls back to the action's default timeout

## Top-Level Options

| Key | Aliases | Type | Default | Description |
|---|---|---|---|---|
| `enabled` | `Enabled` | `bool` | `false` (`true` in `default.toml`) | Master enable flag (schema compatibility). |
| `local_cache` | `LocalCache`, `localcache` | `bool` | `false` | Reserved schema field from Go `indexer`. |
| `temp_dir` | `TempDir`, `tempdir` | `string` | `""` | Reserved schema field from Go `indexer`. |
| `optimize` | `Optimize` | `bool` | `false` (`true` in `default.toml`) | Reserved schema field from Go `indexer`. |
| `header_timeout` | `HeaderTimeout`, `headertimeout` | `string` | `""` | Reserved schema field for HTTP header probing. |
| `header_size` | `HeaderSize`, `headersize` | `u64` | `0` | Reserved schema field for HTTP header size. |
| `force_download` | `DownloadMime`, `forcedownload` | `string` | `""` | Reserved schema field for forced download MIME regex. |
| `max_download_size` | `MaxDownloadSize`, `maxdownloadsize` | `u64` | `0` | Reserved schema field for remote download cap. |
| `file_map` | `FileMap`, `filemap` | `array` | `[]` | List of `{ Alias, Folder }` path mappings (schema compatibility). |
| `url_regexp` | `URLRegexp`, `urlregexp` | `string[]` | `[]` | Reserved URL regex filters (schema compatibility). |

## `[Checksum]`

| Key | Aliases | Type | Default | Description |
|---|---|---|---|---|
| `enabled` | `Enabled` | `bool` | `false` | Enables `ActionChecksum`. |
| `name` | `Name` | `string` | `"checksum"` | Action name and key under `ResultV2.metadata`. |
| `digest` | `Digest` | `string[]` | `[]` (`["sha512"]` in `default.toml`) | Digest algorithms to compute in a single pass. Case-insensitive. |

Supported digest values: `md5`, `sha1` / `sha-1`, `sha256` / `sha-256`, `sha512` / `sha-512`, `sha3-256` / `sha3_256`, `sha3-512` / `sha3_512`, `blake2b` / `blake2b-512` / `blake2b512`, `blake2s` / `blake2s-256` / `blake2s256`.

## `[Siegfried]`

| Key | Aliases | Type | Default | Description |
|---|---|---|---|---|
| `enabled` | `Enabled` | `bool` | `false` (`true` in `default.toml`) | Enables `ActionSiegfried`. |
| `address` | `Address`, `address` | `string` | `"http://localhost:5138"` | Base URL of `sf -serve`. `http://` is added if no scheme is present. |
| `timeout` | `Timeout`, `timeout` | `string` | `"30s"` | HTTP request timeout. |
| `archive` | `Archive`, `archive` | `bool` | `false` | Appends `z=true` to inspect archive contents. |
| `online` | `Online`, `online` | `bool` | `false` | Adds `ALL_PROTO` capability flag. |
| `signature` | `Signature`, `signature` | `string` | `""` (`"internal"` in `default.toml`) | Optional signature file passed as `sig=...`. Empty or `"internal"` omits the parameter. |
| `stream_size` | `StreamSize`, `streamsize` | `usize` | `0` | Maximum bytes sent in streaming `POST` mode (`0` = unlimited). |
| `mime_map` | `MimeMap`, `mimemap` | `map<string, string>` | see `default.toml` | Fallback PRONOM ID → MIME type mapping when Siegfried returns no MIME. |
| `type_map` | `TypeMap`, `typemap` | `map<string, { Type, Subtype }>` | see `default.toml` | PRONOM ID → `{ file_type, subtype }` classification mapping. |

## `[XML]`

| Key | Aliases | Type | Default | Description |
|---|---|---|---|---|
| `enabled` | `Enabled` | `bool` | `false` (`true` in `default.toml`) | Enables `ActionXml`. |
| `format` | `Format` | `map<string, ConfigXmlFormat>` | 4 built-in formats | Named XML signature rules (see below). |

Each `[XML.Format.<RuleName>]` entry accepts:

| Key | Aliases | Type | Description |
|---|---|---|---|
| `element` | `Element` | `string` | Element name to match (lowercased). Defaults to `<RuleName>` if empty. |
| `regexp` | `Regexp` | `bool` | If `true`, attribute values are matched as regular expressions. |
| `attributes` | `Attributes` | `map<string, string>` | Map of attribute name → expected value (or regex). Matching any configured attribute succeeds. |
| `pronom` | `Pronom` | `string` | PRONOM ID to assign on match. |
| `mime` | `Mime` | `string` | MIME type to assign on match. |
| `file_type` | `Type` | `string` | `ResultV2.type` value on match. |
| `subtype` | `Subtype` | `string` | `ResultV2.subtype` value on match. |

Default rules in `data/default.toml`: `FineReader10`, `CSLXML`, `mets`, `mei`.

## `[JSON]`

| Key | Aliases | Type | Default | Description |
|---|---|---|---|---|
| `enabled` | `Enabled` | `bool` | `false` (`true` in `default.toml`) | Enables `ActionJson`. |
| `format` | `Format` | `map<string, ConfigJsonFormat>` | `CSL` | Named JSON signature rules (see below). |

Each `[JSON.Format.<RuleName>]` entry accepts:

| Key | Aliases | Type | Description |
|---|---|---|---|
| `mandatory_fields` | `MandatoryFields`, `mandatoryfields` | `string[]` | Field names that **must all** appear anywhere in the JSON document (case-insensitive). |
| `optional_fields` | `OptionalFields`, `optionalfields` | `string[]` | Optional field names counted toward `num_optionals` (case-insensitive). |
| `num_optionals` | `NumOptionals`, `numoptionals` | `usize` | Minimum number of `optional_fields` required for a match. |
| `pronom` | `Pronom` | `string` | PRONOM ID to assign on match. |
| `mime` | `Mime` | `string` | MIME type to assign on match. |
| `file_type` | `Type` | `string` | `ResultV2.type` value on match. |
| `subtype` | `Subtype` | `string` | `ResultV2.subtype` value on match. |

## `[FFMPEG]`

| Key | Aliases | Type | Default | Description |
|---|---|---|---|---|
| `enabled` | `Enabled` | `bool` | `false` | Enables `ActionFfprobe`. |
| `ffprobe` | `FFProbe`, `ffprobe` | `string` | `"ffprobe"` | Path or command name for `ffprobe`. |
| `wsl` | `Wsl` | `bool` | `false` | Run `ffprobe` via `wsl <ffprobe> ...`. |
| `timeout` | `Timeout` | `string` | `"15s"` | Parsed timeout duration (currently stored for compatibility; process execution does not yet enforce a hard kill). |
| `online` | `Online` | `bool` | `false` | Adds `ALL_PROTO` capability flag. |
| `mime` | `Mime` | `array` | `[]` | Rules `{ Video, Audio, Format, Mime }` mapping `ffprobe` format/stream combinations to a MIME type. |

## `[ImageMagick]`

| Key | Aliases | Type | Default | Description |
|---|---|---|---|---|
| `enabled` | `Enabled` | `bool` | `false` | Enables `ActionIdentify`. |
| `convert` | `Convert` | `string` | `"magick"` | Primary ImageMagick command (split on whitespace). |
| `identify` | `Identify` | `string` | `""` | Fallback command if `convert` is empty. |
| `wsl` | `Wsl` | `bool` | `false` | Run the command via `wsl`. |
| `timeout` | `Timeout` | `string` | `"30s"` | Parsed timeout duration (currently stored for compatibility; process execution does not yet enforce a hard kill). |
| `online` | `Online` | `bool` | `false` | Adds `ALL_PROTO` capability flag. |

## `[Tika]`

| Key | Aliases | Type | Default | Description |
|---|---|---|---|---|
| `enabled` | `Enabled` | `bool` | `false` | Enables `tika` and/or `fulltext` actions (whichever URLs are non-empty). |
| `address_meta` | `AddressMeta`, `addressMeta`, `addressmeta` | `string` | `""` | Tika endpoint URL for metadata extraction (`tika` action). |
| `address_fulltext` | `AddressFulltext`, `addressFulltext`, `addressfulltext` | `string` | `""` | Tika endpoint URL for full-text extraction (`fulltext` action, reads `X-TIKA:content`). |
| `timeout` | `Timeout` | `string` | `"30s"` | HTTP request timeout. |
| `regexp_mime_meta` | `RegexpMimeMeta`, `regexpMimeMeta`, `regexpmimemeta` | `string` | `""` | Include regex for `tika`. |
| `regexp_mime_meta_not` | `RegexpMimeMetaNot`, `regexpMimeMetaNot`, `regexpmimemetanot` | `string` | `""` | Exclude regex for `tika`. |
| `regexp_mime_fulltext` | `RegexpMimeFulltext`, `regexpMimeFulltext`, `regexpmimefulltext` | `string` | `""` | Include regex for `fulltext`. |
| `regexp_mime_fulltext_not` | `RegexpMimeFulltextNot`, `regexpMimeFulltextNot`, `regexpmimefulltextnot` | `string` | `""` | Exclude regex for `fulltext`. |
| `online` | `Online` | `bool` | `false` | Adds `ALL_PROTO` capability flag. |

## `[Clamav]`

| Key | Aliases | Type | Default | Description |
|---|---|---|---|---|
| `enabled` | `Enabled` | `bool` | `false` | Enables `ActionClamAv`. |
| `clam_scan` | `ClamScan`, `clamscan` | `string` | `"clamscan"` | Path or command name for `clamscan`. |
| `wsl` | `Wsl` | `bool` | `false` | Run `clamscan` via `wsl`. |
| `timeout` | `Timeout` | `string` | `"60s"` | Parsed timeout duration (currently stored for compatibility; process execution does not yet enforce a hard kill). |

## `[YaraX]`

| Key | Aliases | Type | Default | Description |
|---|---|---|---|---|
| `enabled` | `Enabled` | `bool` | `false` | Enables `ActionYaraX`. |
| `rules_files` | `RulesFiles`, `rulesfiles` | `string[]` | `[]` | Paths to `.yar` source files, or exactly one serialized compiled rules file when `compiled = true`. |
| `compiled` | `Compiled` | `bool` | `false` | If `true`, deserializes pre-compiled rules via `Rules::deserialize`. |
| `fast_scan` | `FastScan`, `fastscan` | `bool` | `false` | Enables `yara-x` fast scan mode. |
| `timeout` | `Timeout` | `string` | `"0s"` | Per-scan timeout enforced by `yara_x::Scanner::set_timeout` (`0s` = unlimited). |
| `max_matches_per_pattern` | `MaxMatchesPerPattern`, `maxmatchesperpattern` | `usize` | `0` | Limits matches reported per pattern (`0` = library default). |
| `stream_size` | `StreamSize`, `streamsize` | `usize` | `67108864` (64 MiB) | Maximum bytes buffered in streaming mode. |

## `[NSRL]`

| Key | Aliases | Type | Default | Description |
|---|---|---|---|---|
| `enabled` | `Enabled` | `bool` | `false` | Registers placeholder `ActionNsrl` (always returns an error explaining BadgerDB is unsupported in Rust). |
| `badger` | `Badger` | `string` | `""` | Path to the NSRL BadgerDB directory (echoed in the error message). |

## `[[External]]`

Each `[[External]]` table registers an `ActionExternal` HTTP microservice client:

| Key | Aliases | Type | Default | Description |
|---|---|---|---|---|
| `name` | `Name` | `string` | `""` | Action name and `ResultV2.metadata` key. |
| `address` | `Address` | `string` | `""` | Service URL. For `EACTURL`, `%s` is replaced with the percent-encoded file path (or appended if `%s` is absent). |
| `mimetype` | `Mimetype`, `MimeType` | `string` | `""` | Optional MIME regex filter (empty matches all). |
| `call_type` | `CallType`, `calltype` | `string` | `"EACTURL"` | `"EACTURL"` (HTTP `GET`) or `"EACTJSONPOST"` (HTTP `POST` with `{"filename": "..."}`). |
| `action_capabilities` | `ActionCapabilities`, `actioncapabilities` | `string[]` | `["ACTFILE"]` | Capability strings: `ACTFILE`, `ACTHTTP`, `ACTHTTPS`, `ACTHEAD`, `ACTSTREAM`, `ACTALLPROTO`, `ACTFILEHEAD`, `ACTFILEFULL`. |

## `[MimeRelevance]`

Map of named rules (`[MimeRelevance.1]`, `[MimeRelevance.2]`, …) controlling which MIME type is selected as `ResultV2.mimetype`:

| Key | Aliases | Type | Description |
|---|---|---|---|
| `regexp` | `Regexp` | `string` | Regular expression matched against each candidate MIME type. |
| `weight` | `Weight` | `i32` | Score assigned when matched (default baseline is `100`; `< 100` demotes, `> 100` promotes). |

Rules are evaluated in `BTreeMap` key order, and the **last matching rule** determines a MIME type's score.

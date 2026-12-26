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
use std::io::Cursor;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use indexer::actions::{ActionChecksum, ActionJson, ActionSiegfried, ActionXml, ActionYaraX};
use indexer::config::{ConfigSiegfried, ConfigYaraX};
use indexer::{ActionDispatcher, Config};

#[test]
fn embedded_default_config_parses_cleanly() {
    let cfg = Config::default_embedded().expect("default.toml should parse");
    assert!(cfg.enabled);
    assert!(cfg.siegfried.enabled);
    assert_eq!(cfg.siegfried.address, "http://localhost:5138");
    assert!(cfg.xml.enabled);
    assert!(cfg.json.enabled);
    assert!(!cfg.mime_relevance.is_empty());
}

#[test]
fn go_lowercase_config_parses_cleanly() {
    let toml_str = r#"
enabled = true
localcache = true
tempdir = "/tmp"
headertimeout = "5s"
headersize = 4096
forcedownload = "application/octet-stream"
maxdownloadsize = 1048576

[siegfried]
enabled = true
address = "http://127.0.0.1:5138"
timeout = "10s"
archive = true
streamsize = 1024

[checksum]
enabled = true
name = "checksum"
digest = ["md5", "sha256", "sha512"]

[yarax]
enabled = false
rulesfiles = ["rules/*.yar"]
fastscan = true
maxmatchesperpattern = 10
streamsize = 2048

[clamav]
enabled = false
clamscan = "clamscan"
wsl = false

[nsrl]
enabled = false
badger = "/data/nsrl"

[tika]
enabled = false
addressmeta = "http://localhost:9998/rmeta/text"
addressfulltext = "http://localhost:9998/rmeta/text"
regexpmimemeta = ".*"
regexpmimefulltext = "^text/"

[imagemagick]
enabled = false
identify = "magick identify"
convert = "magick"

[ffmpeg]
enabled = false
ffprobe = "ffprobe"

[[external]]
name = "custom"
address = "http://localhost:9000/scan?file=%s"
mimetype = "^application/"
calltype = "EACTURL"
actioncapabilities = ["ACTFILE"]

[mimerelevance.1]
regexp = "^application/octet-stream"
weight = 1
"#;
    let cfg: Config = toml::from_str(toml_str).expect("go-style lowercase config should parse");
    assert!(cfg.enabled);
    assert!(cfg.local_cache);
    assert_eq!(cfg.header_size, 4096);
    assert_eq!(cfg.max_download_size, 1048576);
    assert_eq!(cfg.checksum.digest, vec!["md5", "sha256", "sha512"]);
    assert!(cfg.yara_x.fast_scan);
    assert_eq!(cfg.external.len(), 1);
    assert_eq!(cfg.external[0].name, "custom");
}

#[test]
fn checksum_json_xml_and_dispatcher_stream() {
    let mut cfg = Config::default_embedded().unwrap();
    cfg.siegfried.enabled = false;
    cfg.checksum.enabled = true;
    cfg.checksum.digest = vec!["md5".into(), "sha256".into()];

    let dispatcher = ActionDispatcher::from_config(&cfg).unwrap();
    assert!(dispatcher.action_names().contains(&"checksum"));
    assert!(dispatcher.action_names().contains(&"json"));
    assert!(dispatcher.action_names().contains(&"xml"));

    let csl_json = br#"{
        "id": "item-1",
        "type": "article-journal",
        "title": "Test Paper",
        "author": [{"family": "Doe", "given": "Jane"}],
        "issued": {"date-parts": [[2026]]}
    }"#;
    let res = dispatcher
        .stream(&mut Cursor::new(&csl_json[..]), "paper.json", None)
        .unwrap();
    assert_eq!(res.size, csl_json.len() as u64);
    assert_eq!(res.file_type, "bibliography");
    assert_eq!(res.subtype, "csljson");
    assert!(res.checksum.contains_key("md5"));
    assert!(res.checksum.contains_key("sha256"));

    let xml_action = ActionXml::new("xml", cfg.xml.format.clone()).unwrap();
    let mut xml_disp = ActionDispatcher::new();
    xml_disp.register(Arc::new(xml_action));
    xml_disp.register(Arc::new(
        ActionChecksum::new("checksum", vec!["sha1".into()]).unwrap(),
    ));
    let mets_xml = br#"<?xml version="1.0"?><mets:mets xmlns:mets="http://www.loc.gov/METS/"></mets:mets>"#;
    let xml_res = xml_disp
        .stream(&mut Cursor::new(&mets_xml[..]), "mets.xml", None)
        .unwrap();
    assert_eq!(xml_res.file_type, "metadata");
    assert_eq!(xml_res.subtype, "METS");
    assert!(xml_res.checksum.contains_key("sha1"));

    let json_action = ActionJson::new("json", cfg.json.format);
    let mut json_disp = ActionDispatcher::new();
    json_disp.register(Arc::new(json_action));
    let non_csl = br#"{"foo": "bar"}"#;
    let res2 = json_disp
        .stream(&mut Cursor::new(&non_csl[..]), "other.json", None)
        .unwrap();
    assert!(res2.file_type.is_empty());
}

struct ServerGuard(Child);

impl Drop for ServerGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn siegfried_server_mode_live_get_and_post() {
    if Command::new("sf").arg("-version").output().is_err() {
        eprintln!("skipping live sf -serve test: 'sf' not found in PATH");
        return;
    }

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let addr = format!("127.0.0.1:{port}");

    let child = Command::new("sf")
        .args(["-serve", &addr])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("failed to start sf -serve");
    let _guard = ServerGuard(child);

    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if std::net::TcpStream::connect(&addr).is_ok() {
            break;
        }
        assert!(Instant::now() < deadline, "sf -serve did not start in time");
        thread::sleep(Duration::from_millis(100));
    }

    let mut cfg = ConfigSiegfried::default();
    cfg.enabled = true;
    cfg.address = format!("http://{addr}");
    cfg.timeout = "15s".to_string();

    let sf_action = Arc::new(ActionSiegfried::from_config("siegfried", &cfg));
    let mut dispatcher = ActionDispatcher::new();
    dispatcher.register(sf_action);

    let pdf_bytes = b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n";
    let tmp = tempfile::Builder::new().suffix(".pdf").tempfile().unwrap();
    std::fs::write(tmp.path(), pdf_bytes).unwrap();

    // 1. Local file mode -> GET /identify/{path}?format=json
    let res_file = dispatcher.do_file(tmp.path(), None).unwrap();
    assert!(
        res_file.errors.is_empty(),
        "unexpected errors in do_file: {:?}",
        res_file.errors
    );
    assert_eq!(res_file.mimetype, "application/pdf");
    assert!(
        res_file.pronoms.iter().any(|p| p.starts_with("fmt/")),
        "expected PRONOM id, got {:?}",
        res_file.pronoms
    );
    assert!(res_file.get_metadata("siegfried").is_some());

    // 2. Streaming mode -> POST /identify?format=json (multipart/form-data)
    let res_stream = dispatcher
        .stream(&mut Cursor::new(&pdf_bytes[..]), "sample.pdf", None)
        .unwrap();
    assert!(
        res_stream.errors.is_empty(),
        "unexpected errors in stream: {:?}",
        res_stream.errors
    );
    assert_eq!(res_stream.mimetype, "application/pdf");
    assert!(
        res_stream.pronoms.iter().any(|p| p.starts_with("fmt/")),
        "expected PRONOM id, got {:?}",
        res_stream.pronoms
    );
}

#[test]
fn yarax_native_compile_stream_and_file_scan() {
    let empty_cfg = ConfigYaraX {
        enabled: true,
        ..ConfigYaraX::default()
    };
    assert!(ActionYaraX::from_config("yarax", &empty_cfg).is_err());

    let dir = tempfile::tempdir().unwrap();
    let rule_path = dir.path().join("test.yar");
    let rule_src = r#"
rule detect_magic : sample {
    meta:
        description = "Matches test magic header"
        severity = 2
        verified = true
    strings:
        $m = "INDEXER_YARAX_MAGIC"
    condition:
        $m
}
"#;
    std::fs::write(&rule_path, rule_src).unwrap();

    let cfg = ConfigYaraX {
        enabled: true,
        rules_files: vec![rule_path.to_string_lossy().to_string()],
        compiled: false,
        fast_scan: true,
        timeout: "5s".to_string(),
        max_matches_per_pattern: 5,
        stream_size: 4096,
    };

    let yarax_action = Arc::new(ActionYaraX::from_config("yarax", &cfg).unwrap());
    let mut dispatcher = ActionDispatcher::new();
    dispatcher.register(yarax_action);

    let matching_data = b"prefix INDEXER_YARAX_MAGIC suffix";
    let res_stream = dispatcher
        .stream(&mut Cursor::new(&matching_data[..]), "match.bin", None)
        .unwrap();
    assert!(res_stream.errors.is_empty(), "{:?}", res_stream.errors);
    let yara_meta = res_stream.get_metadata("yarax").expect("yarax metadata");
    assert_eq!(yara_meta["matched"], true);
    assert_eq!(yara_meta["rules"][0]["identifier"], "detect_magic");
    assert_eq!(yara_meta["rules"][0]["tags"][0], "sample");
    assert_eq!(
        yara_meta["rules"][0]["metadata"]["description"],
        "Matches test magic header"
    );
    assert_eq!(yara_meta["rules"][0]["metadata"]["severity"], 2);
    assert_eq!(yara_meta["rules"][0]["metadata"]["verified"], true);

    let non_matching_data = b"nothing interesting here";
    let res_nomatch = dispatcher
        .stream(&mut Cursor::new(&non_matching_data[..]), "plain.txt", None)
        .unwrap();
    assert!(res_nomatch.errors.is_empty(), "{:?}", res_nomatch.errors);
    let yara_nomatch = res_nomatch.get_metadata("yarax").expect("yarax metadata");
    assert_eq!(yara_nomatch["matched"], false);
    assert_eq!(yara_nomatch["rules"].as_array().unwrap().len(), 0);

    let sample_path = dir.path().join("sample.bin");
    std::fs::write(&sample_path, matching_data).unwrap();
    let res_file = dispatcher.do_file(&sample_path, None).unwrap();
    assert!(res_file.errors.is_empty(), "{:?}", res_file.errors);
    let yara_file = res_file.get_metadata("yarax").expect("yarax metadata");
    assert_eq!(yara_file["matched"], true);
    assert_eq!(yara_file["rules"][0]["identifier"], "detect_magic");

    // Pre-compiled rules round-trip
    let mut compiler = yara_x::Compiler::new();
    compiler.add_source(rule_src).unwrap();
    let compiled_bytes = compiler.build().serialize().unwrap();
    let compiled_path = dir.path().join("test.yrc");
    std::fs::write(&compiled_path, compiled_bytes).unwrap();

    let compiled_cfg = ConfigYaraX {
        enabled: true,
        rules_files: vec![compiled_path.to_string_lossy().to_string()],
        compiled: true,
        ..ConfigYaraX::default()
    };
    let compiled_action = ActionYaraX::from_config("yarax", &compiled_cfg).unwrap();
    let mut compiled_disp = ActionDispatcher::new();
    compiled_disp.register(Arc::new(compiled_action));
    let res_compiled = compiled_disp.do_file(&sample_path, None).unwrap();
    assert_eq!(
        res_compiled.get_metadata("yarax").unwrap()["matched"],
        true
    );
}

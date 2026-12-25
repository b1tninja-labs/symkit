//! ROADMAP rows of the `mcp` area, driven through `serve` over in-memory buffers. Every PDB and image here is
//! synthesised. `mcp.http` is not built.

use std::fmt::Write as _;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use jsoncore::{EncodeOptions, Options, Value};
use pdbkit::key::{FileName, SymbolId, SymbolKey};
use pdbkit::pdb::{BIG_MAGIC, pdb_id};
use symsrvkit::binding::PdbKeyReader;
use symsrvkit::resolver::{Budget, Fetch, FetchError, Upstream};
use symsrvkit::store::{Config as StoreConfig, Store, SystemClock};
use symsrvkit_mcp::{Config, IndexConfig, MAX_MESSAGE_BYTES, UpstreamConfig, serve};

const PAGE: usize = 512;
const GUID: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
const TOOL_NAMES: [&str; 12] = [
    "symbol_lookup",
    "pe_debug_info",
    "pdb_info",
    "find_pdb_for_binary",
    "fetch_symbols",
    "cache_stats",
    "cache_evict",
    "local_index_add",
    "local_index_list",
    "local_index_remove",
    "upstream_status",
    "client_config",
];

// Synthesised files.

fn words(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_le_bytes()).collect()
}

/// Appends `data` as whole pages and returns their numbers.
fn place(file: &mut Vec<u8>, data: &[u8]) -> Vec<u32> {
    let mut pages = Vec::new();
    for chunk in data.chunks(PAGE) {
        pages.push(u32::try_from(file.len() / PAGE).unwrap());
        file.extend_from_slice(chunk);
        file.resize(file.len().next_multiple_of(PAGE), 0);
    }
    pages
}

/// A Big MSF PDB with streams 0 (empty) and 1 (the PDB information stream).
fn pdb(age: u32) -> Vec<u8> {
    let mut info = words(&[20_000_404, 0x5566_7788, age]);
    info.extend(GUID);
    let mut file = vec![0; 3 * PAGE];
    let pages = place(&mut file, &info);
    let mut directory = words(&[2, 0, u32::try_from(info.len()).unwrap()]);
    directory.extend(words(&pages));
    let dir_pages = place(&mut file, &directory);
    let map_pages = place(&mut file, &words(&dir_pages));
    let mut head = BIG_MAGIC.to_vec();
    head.extend(words(&[
        u32::try_from(PAGE).unwrap(),
        1,
        u32::try_from(file.len() / PAGE).unwrap(),
        u32::try_from(directory.len()).unwrap(),
        0,
    ]));
    head.extend(words(&map_pages));
    file[..head.len()].copy_from_slice(&head);
    file
}

fn put16(f: &mut [u8], at: usize, v: u16) {
    f[at..at + 2].copy_from_slice(&v.to_le_bytes());
}

fn put32(f: &mut [u8], at: usize, v: u32) {
    f[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

/// A PE32+ image with one section holding one `CodeView` entry that names `pdb_path`.
fn image(age: u32, pdb_path: &[u8]) -> Vec<u8> {
    const LFANEW: usize = 0x80;
    const OPTIONAL: usize = LFANEW + 24;
    const RAW: usize = 0x400;
    let mut data = b"RSDS".to_vec();
    data.extend(GUID);
    data.extend(age.to_le_bytes());
    data.extend(pdb_path);
    data.push(0);
    let mut f = vec![0; RAW + 0x2000];
    f[..2].copy_from_slice(b"MZ");
    put32(&mut f, 0x3c, 0x80);
    f[LFANEW..LFANEW + 4].copy_from_slice(b"PE\0\0");
    put16(&mut f, LFANEW + 4, 0x8664);
    put16(&mut f, LFANEW + 6, 1);
    put32(&mut f, LFANEW + 8, 0x0A8F_40E1);
    put16(&mut f, LFANEW + 20, 240);
    put16(&mut f, OPTIONAL, 0x20b);
    put32(&mut f, OPTIONAL + 32, 0x1000);
    put32(&mut f, OPTIONAL + 36, 0x200);
    put32(&mut f, OPTIONAL + 56, 0x3000);
    put32(&mut f, OPTIONAL + 60, 0x400);
    put32(&mut f, OPTIONAL + 108, 16);
    put32(&mut f, OPTIONAL + 160, 0x1000);
    put32(&mut f, OPTIONAL + 164, 28);
    let section = OPTIONAL + 240;
    put32(&mut f, section + 8, 0x2000);
    put32(&mut f, section + 12, 0x1000);
    put32(&mut f, section + 16, 0x2000);
    put32(&mut f, section + 20, 0x400);
    put32(&mut f, RAW + 12, 2);
    put32(&mut f, RAW + 16, u32::try_from(data.len()).unwrap());
    put32(&mut f, RAW + 24, u32::try_from(RAW + 28).unwrap());
    f[RAW + 28..RAW + 28 + data.len()].copy_from_slice(&data);
    f
}

fn base64(data: &[u8]) -> String {
    const ABC: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let mut b = [0; 3];
        b[..chunk.len()].copy_from_slice(chunk);
        let n = u32::from_be_bytes([0, b[0], b[1], b[2]]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ABC[(n >> (18 - 6 * i) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn id(age: u32) -> String {
    pdb_id(GUID, age).unwrap().as_str().to_owned()
}

// The sandbox and the client.

struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("symsrvkit-mcp-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(path.join("allowed")).unwrap();
        fs::create_dir_all(path.join("outside")).unwrap();
        // The long, plain spelling: the server refuses `\\?\` and 8.3 names in messages.
        let long = fs::canonicalize(&path).unwrap();
        let text = long.to_str().unwrap();
        Self(PathBuf::from(text.strip_prefix(r"\\?\").unwrap_or(text)))
    }

    fn file(&self, relative: &str, bytes: &[u8]) -> PathBuf {
        let path = relative.split('/').fold(self.0.clone(), |p, c| p.join(c));
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, bytes).unwrap();
        path
    }

    fn config(&self) -> Config {
        let mut config = Config::new(self.0.join("cache"));
        config.allow_read = vec![self.0.join("allowed")];
        config
    }

    fn cache_put(&self, name: &str, age: u32) {
        let store = Store::open(
            &self.0.join("cache"),
            StoreConfig::default(),
            Box::new(SystemClock),
            Arc::new(PdbKeyReader),
        )
        .unwrap();
        let key = SymbolKey {
            file: FileName::new(name).unwrap(),
            id: SymbolId::new(&id(age)).unwrap(),
        };
        store.put(&key, &mut pdb(age).as_slice(), "test").unwrap();
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn parse(bytes: &[u8]) -> Value {
    let mut options = Options::default();
    options.limits.max_input_bytes = 4 << 20;
    jsoncore::parse(bytes, &options).unwrap()
}

fn text(value: &Value) -> String {
    String::from_utf8(jsoncore::encode(value, &EncodeOptions::default()).unwrap()).unwrap()
}

fn s(t: impl Into<String>) -> Value {
    Value::String(t.into())
}

fn raw(config: Config, input: &[u8]) -> Vec<Value> {
    let mut output = Vec::new();
    serve(config, Cursor::new(input), &mut output).unwrap();
    assert!(output.is_empty() || output.ends_with(b"\n"));
    output
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .map(parse)
        .collect()
}

const HELLO: &str = r#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
"#;

/// Initialises, sends the requests `(method, params as JSON)` in one session and returns their replies.
fn session(config: Config, requests: &[(&str, String)]) -> Vec<Value> {
    let mut input = HELLO.to_owned();
    for (n, (method, params)) in requests.iter().enumerate() {
        let id = n + 1;
        writeln!(
            input,
            "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"{method}\",\"params\":{params}}}"
        )
        .unwrap();
    }
    let mut replies = raw(config, input.as_bytes());
    replies.remove(0);
    assert_eq!(replies.len(), requests.len());
    replies
}

fn tool(name: &str, arguments: &str) -> (&'static str, String) {
    (
        "tools/call",
        format!("{{\"name\":\"{name}\",\"arguments\":{arguments}}}"),
    )
}

fn at<'a>(value: &'a Value, path: &str) -> &'a Value {
    path.split('.').fold(value, |v, part| {
        let next = match part.parse::<usize>() {
            Ok(i) => v.as_array().and_then(|a| a.get(i)),
            Err(_) => v.get(part),
        };
        next.unwrap_or_else(|| panic!("no {part} of {path} in {}", text(v)))
    })
}

/// The structured content of a successful tool call.
fn ok(reply: &Value) -> &Value {
    let is_error = at(reply, "result.isError").as_bool();
    assert_eq!(is_error, Some(false), "{}", text(reply));
    at(reply, "result.structuredContent")
}

fn code(reply: &Value) -> &str {
    let is_error = at(reply, "result.isError").as_bool();
    assert_eq!(is_error, Some(true), "{}", text(reply));
    string(reply, "result.structuredContent.error.code")
}

fn num(value: &Value, path: &str) -> u64 {
    at(value, path).as_u64().unwrap()
}

fn string<'a>(value: &'a Value, path: &str) -> &'a str {
    at(value, path).as_str().unwrap()
}

fn quoted(path: &Path) -> String {
    text(&s(path.to_str().unwrap()))
}

fn lookup(name: &str, age: u32) -> (&'static str, String) {
    let arguments = format!("{{\"file\":\"{name}\",\"id\":\"{}\"}}", id(age));
    tool("symbol_lookup", &arguments)
}

fn upload(name: &str, field: &str, data: &[u8]) -> (&'static str, String) {
    let data = format!("{{\"data_base64\":\"{}\"}}", base64(data));
    let arguments = if field.is_empty() {
        data
    } else {
        format!("{{\"{field}\":{data}}}")
    };
    tool(name, &arguments)
}

/// The served definitions of all twelve tools.
fn assert_schemas(reply: &Value) {
    let tools = at(reply, "result.tools").as_array().unwrap();
    let names: Vec<&str> = tools.iter().map(|t| string(t, "name")).collect();
    assert_eq!(names, TOOL_NAMES);
    for t in tools {
        assert_eq!(string(t, "inputSchema.type"), "object");
        for schema in ["inputSchema", "outputSchema"] {
            let schema = at(t, schema);
            assert!(string(schema, "$schema").contains("2020-12"));
            // `$defs` is inlined exactly where something refers to it.
            let refers = text(schema).contains("\"$ref\"");
            assert_eq!(schema.get("$defs").is_some(), refers, "{}", text(schema));
        }
    }
    assert_eq!(num(&tools[0], "inputSchema.$defs.fileName.maxLength"), 255);
}

// Rows.

#[test]
fn row_mcp_framing() {
    let dir = Dir::new();
    let request = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n";
    let early = raw(dir.config(), request);
    assert_eq!(at(&early[0], "error.code").as_i64(), Some(-32600));

    let mut input = HELLO.as_bytes().to_vec();
    input.extend_from_slice(b"\n{not json}\n\xff\xfe\n[]\n");
    input.extend_from_slice("[".repeat(100_000).as_bytes());
    input.extend_from_slice(b"\n{\"jsonrpc\":\"1.0\",\"id\":2,\"method\":\"ping\"}\n");
    input.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":null,\"method\":\"ping\"}\n");
    input.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"no/such\"}\n");
    input.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":9,\"result\":{}}\n");
    input.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\"}\n");
    input.extend(std::iter::repeat_n(b' ', MAX_MESSAGE_BYTES + 1));
    input.extend_from_slice(b"\n{\"jsonrpc\":\"2.0\",\"id\":\"last\",\"method\":\"ping\"}");
    let replies = raw(dir.config(), &input);
    let codes: Vec<i64> = replies
        .iter()
        .filter_map(|r| r.get("error"))
        .map(|e| at(e, "code").as_i64().unwrap())
        .collect();
    assert_eq!(
        codes,
        [
            -32700, -32700, -32600, -32700, -32600, -32600, -32601, -32600
        ]
    );
    assert_eq!(replies.len(), 10);
    assert_eq!(string(&replies[0], "result.protocolVersion"), "2025-06-18");
    assert!(string(&replies[0], "result.instructions").contains("untrusted"));
    let last = replies.last().unwrap();
    assert_eq!(string(last, "id"), "last");
    assert!(last.get("result").is_some());
}

#[test]
fn row_mcp_tools_offline() {
    let dir = Dir::new();
    dir.cache_put("cached.pdb", 1);
    dir.file("allowed/idx/local.pdb", &pdb(2));
    let mut config = dir.config();
    config.indexes = vec![IndexConfig {
        name: "private".into(),
        root: dir.0.join("allowed").join("idx"),
    }];
    config.upstreams = vec![UpstreamConfig {
        name: "msdl".into(),
        host: "example.invalid".into(),
        user_agent: "agent".into(),
    }];
    let meta = dir.0.join("cache").join(".meta").join("cached.pdb");
    let meta = meta.join(format!("{}.json", id(1)));
    let before = fs::read_to_string(&meta).unwrap();
    // Access times are in seconds.
    std::thread::sleep(std::time::Duration::from_millis(1100));

    // A PDB path with a bidirectional control and an escape.
    let exe = image(2, "C:\\bu\u{202e}ild\u{1b}\\local.pdb".as_bytes());
    let by_key = format!("{{\"file\":\"cached.pdb\",\"id\":\"{}\"}}", id(1));
    let replies = session(
        config,
        &[
            ("tools/list", "{}".into()),
            lookup("cached.pdb", 1),
            lookup("local.pdb", 2),
            lookup("absent.pdb", 3),
            upload("pe_debug_info", "binary", &exe),
            tool("pdb_info", &by_key),
            upload("pdb_info", "", &pdb(7)),
            upload("pdb_info", "", b"abc"),
            tool("cache_stats", "{}"),
            tool("local_index_list", "{}"),
            tool("upstream_status", "{\"probe\":true}"),
            tool(
                "client_config",
                "{\"client\":\"windbg\",\"local_cache\":\"c\"}",
            ),
            tool("client_config", "{\"client\":\"ghidra\"}"),
            tool(
                "client_config",
                "{\"client\":\"windbg\",\"local_cache\":\"a;b\"}",
            ),
            tool(
                "symbol_lookup",
                "{\"file\":\"../x.pdb\",\"id\":\"123456789\"}",
            ),
            tool("symbol_lookup", "{\"file\":\"x.pdb\"}"),
            upload("pe_debug_info", "binary", b"abc"),
            tool("no_such_tool", "{}"),
        ],
    );

    assert_schemas(&replies[0]);

    let cached = ok(&replies[1]);
    assert_eq!(string(cached, "provenance.source"), "cache");
    assert_eq!(string(cached, "sha256").len(), 64);
    assert_eq!(num(cached, "size"), pdb(1).len() as u64);
    let relpath = format!("cached.pdb/{}/cached.pdb", id(1));
    assert_eq!(string(cached, "relpath"), relpath);
    assert_eq!(fs::read_to_string(&meta).unwrap(), before, "a lookup wrote");

    let local = ok(&replies[2]);
    assert_eq!(string(local, "provenance.source"), "local");
    assert_eq!(string(local, "provenance.index"), "private");
    assert_eq!(string(local, "sha256").len(), 64);
    assert_eq!(string(local, "relpath"), "local.pdb");

    let absent = ok(&replies[3]);
    assert_eq!(at(absent, "found").as_bool(), Some(false));
    assert_eq!(string(absent, "provenance.source"), "none");

    let info = ok(&replies[4]);
    assert_eq!(string(info, "machine"), "x64");
    assert_eq!(string(info, "pe_id"), "0A8F40E13000");
    assert_eq!(string(info, "codeview.pdb_id"), id(2));
    assert_eq!(string(info, "codeview.pdb_name"), "C:\\build\\local.pdb");
    assert_eq!(string(info, "codeview.pdb_file"), "local.pdb");
    assert_eq!(num(info, "debug_entries.0.type"), 2);

    let by_store = ok(&replies[5]);
    assert_eq!(at(by_store, "matches_requested").as_bool(), Some(true));
    assert_eq!(num(by_store, "page_size"), 512);
    assert_eq!(num(ok(&replies[6]), "age"), 7);
    assert_eq!(num(ok(&replies[6]), "num_streams"), 2);
    assert_eq!(string(ok(&replies[7]), "msf"), "invalid");

    let stats = ok(&replies[8]);
    assert_eq!(num(stats, "entries"), 1);
    assert_eq!(num(stats, "bytes"), pdb(1).len() as u64);
    assert_eq!((num(stats, "hits"), num(stats, "misses")), (3, 1));

    assert_eq!(num(ok(&replies[9]), "indexes.0.entries"), 1);
    let upstream = ok(&replies[10]);
    assert_eq!(at(upstream, "upstreams.0.enabled").as_bool(), Some(false));
    assert_eq!(at(upstream, "upstream_disabled").as_bool(), Some(true));
    assert!(string(ok(&replies[11]), "symbol_path").starts_with("srv*c*"));
    let unconfirmed = at(ok(&replies[12]), "unconfirmed").as_array().unwrap();
    assert_ne!(unconfirmed.len(), 0);
    assert_eq!(code(&replies[13]), "E_BAD_ARGUMENT");
    assert_eq!(code(&replies[14]), "E_BAD_ARGUMENT");
    assert_eq!(code(&replies[15]), "E_BAD_ARGUMENT");
    assert_eq!(code(&replies[16]), "E_NOT_A_PE");
    assert_eq!(at(&replies[17], "error.code").as_i64(), Some(-32602));
}

/// `value` without the prose of its `description` members.
fn without_descriptions(value: &Value) -> Value {
    match value {
        Value::Object(members) => Value::Object(
            members
                .iter()
                .filter(|(k, v)| k != "description" || v.as_str().is_none())
                .map(|(k, v)| (k.clone(), without_descriptions(v)))
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.iter().map(without_descriptions).collect()),
        other => other.clone(),
    }
}

/// Every `$ref` of `value` must be met by a definition of `root`, and each such definition must be the document's.
fn assert_defs(value: &Value, root: &Value, defs: &Value) {
    match value {
        Value::Object(members) => {
            for (k, v) in members {
                if k == "$ref" {
                    let name = v.as_str().unwrap().strip_prefix("#/$defs/").unwrap();
                    let served = at(root, "$defs").get(name).unwrap();
                    let documented = defs.get(name).unwrap();
                    assert_eq!(
                        text(&without_descriptions(served)),
                        text(&without_descriptions(documented)),
                        "$defs.{name}"
                    );
                    assert_defs(served, root, defs);
                } else if k != "$defs" {
                    assert_defs(v, root, defs);
                }
            }
        }
        Value::Array(a) => a.iter().for_each(|v| assert_defs(v, root, defs)),
        _ => {}
    }
}

/// The served schemas are those of `docs/mcp.md` sections 3 and 4, apart from the wording of descriptions.
#[test]
fn row_mcp_tools_schemas_match_the_document() {
    let document = include_str!("../../../docs/mcp.md").replace("\r\n", "\n");
    let blocks: Vec<Value> = document
        .split("\n```json\n")
        .skip(1)
        .map(|b| parse(b.split("\n```").next().unwrap().as_bytes()))
        .collect();
    let defs = blocks.iter().find_map(|b| b.get("$defs")).unwrap();
    let dir = Dir::new();
    let listed = session(dir.config(), &[("tools/list", "{}".into())]);
    let tools = at(&listed[0], "result.tools").as_array().unwrap();
    assert_eq!(tools.len(), TOOL_NAMES.len());
    for served in tools {
        let name = string(served, "name");
        let documented = blocks
            .iter()
            .find(|b| b.get("name").and_then(Value::as_str) == Some(name))
            .unwrap_or_else(|| panic!("{name} is not in docs/mcp.md"));
        for key in ["inputSchema", "outputSchema"] {
            let schema = at(served, key);
            assert_defs(schema, schema, defs);
            // A tool the document gives no output schema is not held to one.
            let Some(expected) = documented.get(key) else {
                continue;
            };
            let Value::Object(members) = schema else {
                panic!("{name} {key} is no object");
            };
            let own = Value::Object(
                members
                    .iter()
                    .filter(|(k, _)| k != "$schema" && k != "$defs")
                    .cloned()
                    .collect(),
            );
            assert_eq!(
                text(&without_descriptions(&own)),
                text(&without_descriptions(expected)),
                "{name} {key}"
            );
        }
    }
}

#[test]
fn row_mcp_tools_mutating() {
    let dir = Dir::new();
    dir.cache_put("cached.pdb", 1);
    dir.file("allowed/idx/sub/local.pdb", &pdb(2));
    let mut broken = BIG_MAGIC.to_vec();
    broken.resize(600, 0);
    dir.file("allowed/idx/broken.pdb", &broken);
    let index = quoted(&dir.0.join("allowed").join("idx"));
    let add = |rest: &str| tool("local_index_add", &format!("{{\"dir\":{index}{rest}}}"));

    let replies = session(
        dir.config(),
        &[
            add(""),
            tool("local_index_list", "{}"),
            add(",\"dry_run\":false,\"recursive\":false,\"name\":\"flat\""),
            add(",\"dry_run\":false"),
            lookup("local.pdb", 2),
            tool("local_index_remove", "{\"name\":\"idx\"}"),
            tool("local_index_list", "{}"),
            tool("local_index_remove", "{\"name\":\"idx\",\"dry_run\":false}"),
            lookup("local.pdb", 2),
            tool("local_index_remove", "{\"name\":\"idx\"}"),
            tool("cache_evict", "{\"max_bytes\":1}"),
            lookup("cached.pdb", 1),
            tool("cache_evict", "{}"),
            tool("cache_evict", "{\"max_bytes\":0}"),
            tool("cache_evict", "{\"max_bytes\":1,\"dry_run\":false}"),
            lookup("cached.pdb", 1),
            add(",\"name\":\"Bad Name\""),
        ],
    );
    let dry = ok(&replies[0]);
    assert_eq!(at(dry, "dry_run").as_bool(), Some(true));
    let counts = (
        num(dry, "scanned"),
        num(dry, "indexed"),
        num(dry, "skipped"),
    );
    assert_eq!(counts, (2, 1, 1));
    assert_eq!(string(dry, "errors.0"), "broken.pdb");
    let empty = at(ok(&replies[1]), "indexes").as_array().unwrap();
    assert!(empty.is_empty(), "a dry run registered an index");
    assert_eq!(num(ok(&replies[2]), "indexed"), 0);
    assert_eq!(string(ok(&replies[3]), "name"), "idx");
    assert_eq!(string(ok(&replies[4]), "provenance.index"), "idx");
    assert_eq!(at(ok(&replies[5]), "removed").as_bool(), Some(false));
    let both = at(ok(&replies[6]), "indexes").as_array().unwrap();
    assert_eq!(both.len(), 2);
    assert_eq!(at(ok(&replies[7]), "removed").as_bool(), Some(true));
    assert_eq!(at(ok(&replies[8]), "found").as_bool(), Some(false));
    assert_eq!(code(&replies[9]), "E_NOT_FOUND");
    let evict = ok(&replies[10]);
    let numbers = (num(evict, "would_remove"), num(evict, "removed"));
    assert_eq!(numbers, (1, 0));
    assert_eq!(at(ok(&replies[11]), "found").as_bool(), Some(true));
    assert_eq!(code(&replies[12]), "E_BAD_ARGUMENT");
    assert_eq!(code(&replies[13]), "E_BAD_ARGUMENT");
    assert_eq!(num(ok(&replies[14]), "removed"), 1);
    assert_eq!(num(ok(&replies[14]), "failed"), 0);
    assert_eq!(at(ok(&replies[15]), "found").as_bool(), Some(false));
    assert_eq!(code(&replies[16]), "E_BAD_ARGUMENT");
    assert!(dir.0.join("allowed/idx/sub/local.pdb").is_file());

    // Quarantine and negative entries are cleared only when asked and not dry.
    let rejected = dir.file("cache/.rejected/abc.not-msf", b"x");
    let negative = dir.file("cache/.negative/x.pdb/123456789", b"9999999999 1\n");
    let clear = "{\"clear_negative\":true,\"clear_rejected\":true";
    let replies = session(dir.config(), &[tool("cache_evict", &format!("{clear}}}"))]);
    assert_eq!(num(ok(&replies[0]), "would_remove"), 2);
    assert!(rejected.exists() && negative.exists());
    let wet = tool("cache_evict", &format!("{clear},\"dry_run\":false}}"));
    let replies = session(dir.config(), &[wet]);
    assert_eq!(num(ok(&replies[0]), "removed"), 2);
    assert!(!rejected.exists() && !negative.exists());

    let mut read_only = dir.config();
    read_only.read_only = true;
    let replies = session(
        read_only,
        &[
            add(""),
            tool("local_index_remove", "{\"name\":\"idx\"}"),
            tool("cache_evict", "{\"max_bytes\":1}"),
            tool("cache_stats", "{}"),
        ],
    );
    for reply in &replies[..3] {
        assert_eq!(code(reply), "E_DISABLED");
    }
    ok(&replies[3]);
}

/// Every property name an input schema declares, at any depth.
fn walk_schema(value: &Value, found: &mut Vec<String>) {
    match value {
        Value::Object(members) => {
            for (k, v) in members {
                if k == "properties" {
                    let names = v.as_object().unwrap().iter();
                    found.extend(names.map(|(name, _)| name.to_ascii_lowercase()));
                }
                if k == "format" {
                    let format = v.as_str().unwrap_or_default();
                    assert!(!format.contains("ur") && !format.contains("host"));
                }
                walk_schema(v, found);
            }
        }
        Value::Array(a) => a.iter().for_each(|v| walk_schema(v, found)),
        _ => {}
    }
}

#[test]
fn row_mcp_no_url() {
    let dir = Dir::new();
    let listed = session(dir.config(), &[("tools/list", "{}".into())]);
    let tools = at(&listed[0], "result.tools").as_array().unwrap();
    assert_eq!(tools.len(), TOOL_NAMES.len());
    let mut names = Vec::new();
    for t in tools {
        let input = at(t, "inputSchema");
        assert_eq!(string(input, "type"), "object");
        assert_eq!(at(input, "additionalProperties").as_bool(), Some(false));
        walk_schema(input, &mut names);
    }
    assert!(names.iter().any(|n| n == "data_base64"), "saw nothing");
    let banned = ["url", "uri", "host", "href", "endpoint", "address", "port"];
    for name in &names {
        for word in banned {
            assert!(!name.contains(word), "input property {name}");
        }
    }
    let url = "{\"url\":\"https://example.invalid/\"}";
    let calls: Vec<_> = TOOL_NAMES.iter().map(|n| tool(n, url)).collect();
    for reply in session(dir.config(), &calls) {
        assert_eq!(code(&reply), "E_BAD_ARGUMENT");
    }
}

#[cfg(windows)]
fn make_link(target: &Path, link: &Path) {
    let status = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "cannot make a junction");
}

#[cfg(unix)]
fn make_link(target: &Path, link: &Path) {
    std::os::unix::fs::symlink(target, link).unwrap();
}

fn read_binary(path: &str) -> (&'static str, String) {
    let arguments = format!("{{\"binary\":{{\"path\":{}}}}}", text(&s(path)));
    tool("pe_debug_info", &arguments)
}

#[test]
fn row_mcp_paths() {
    let dir = Dir::new();
    let inside = dir.file("allowed/a.exe", &image(1, b"a.pdb"));
    let outside = dir.file("outside/b.exe", &image(1, b"b.pdb"));
    let allowed = dir.0.join("allowed");
    let link = allowed.join("link");
    make_link(&dir.0.join("outside"), &link);
    // A link is refused even when it stays inside the root.
    dir.file("allowed/real/c.exe", &image(1, b"c.pdb"));
    let near = allowed.join("near");
    make_link(&allowed.join("real"), &near);
    let a = inside.to_str().unwrap().to_owned();
    let sep = std::path::MAIN_SEPARATOR;

    let mut denied = vec![
        outside.to_str().unwrap().to_owned(),
        format!("{}{sep}..{sep}outside{sep}b.exe", allowed.display()),
        link.join("b.exe").to_str().unwrap().to_owned(),
        "a.exe".to_owned(),
        allowed.to_str().unwrap().to_owned(),
        near.join("c.exe").to_str().unwrap().to_owned(),
    ];
    if cfg!(windows) {
        denied.extend([
            format!(r"\\?\{a}"),
            format!(r"\\.\{a}"),
            r"\\localhost\c$\a.exe".to_owned(),
            format!("{a}:stream"),
            format!("{a}."),
            format!(r"{}\ALLOWE~1\a.exe", dir.0.display()),
            format!(r"{}\NUL", allowed.display()),
        ]);
    }
    let index = |d: &Path| tool("local_index_add", &format!("{{\"dir\":{}}}", quoted(d)));
    let mut calls: Vec<_> = denied.iter().map(|p| read_binary(p)).collect();
    calls.push(read_binary(&a));
    calls.push(read_binary(allowed.join("none.exe").to_str().unwrap()));
    calls.push(index(&dir.0.join("outside")));
    calls.push(index(&link));
    calls.push(upload("pe_debug_info", "binary", &vec![0; (8 << 20) + 1]));
    calls.push(upload("pe_debug_info", "binary", &vec![0; 8 << 20]));
    let both = format!("{{\"path\":{},\"data_base64\":\"\"}}", quoted(&inside));
    calls.push(tool("pe_debug_info", &format!("{{\"binary\":{both}}}")));
    let mut replies = session(dir.config(), &calls).into_iter();
    for path in &denied {
        assert_eq!(code(&replies.next().unwrap()), "E_PATH_DENIED", "{path}");
    }
    let found = replies.next().unwrap();
    assert_eq!(string(ok(&found), "codeview.pdb_file"), "a.pdb");
    let expected = [
        "E_NOT_FOUND",
        "E_PATH_DENIED",
        "E_PATH_DENIED",
        "E_TOO_LARGE",
        "E_NOT_A_PE",
        "E_BAD_ARGUMENT",
    ];
    for want in expected {
        assert_eq!(code(&replies.next().unwrap()), want);
    }

    let mut small = dir.config();
    small.max_binary_bytes = 16;
    assert_eq!(code(&session(small, &[read_binary(&a)])[0]), "E_TOO_LARGE");
    let mut nothing = dir.config();
    nothing.allow_read.clear();
    let refused = session(nothing, &[read_binary(&a)]);
    assert_eq!(code(&refused[0]), "E_PATH_DENIED");
}

#[test]
fn row_mcp_resources_prompts() {
    let dir = Dir::new();
    dir.cache_put("cached.pdb", 1);
    let exe = dir.file("allowed/a.exe", &image(1, b"a.pdb"));
    let read = |uri: &str| ("resources/read", format!("{{\"uri\":\"{uri}\"}}"));
    let get = |params: String| ("prompts/get", params);
    let resolve = |path: &Path| {
        get(format!(
            "{{\"name\":\"resolve_symbols_for_binary\",\"arguments\":{{\"path\":{}}}}}",
            quoted(path)
        ))
    };
    let replies = session(
        dir.config(),
        &[
            ("resources/list", "{}".into()),
            ("resources/templates/list", "{}".into()),
            read("symsrvkit://cache/stats"),
            read("symsrvkit://indexes"),
            read("symsrvkit://upstreams"),
            read("symsrvkit://docs/protocol"),
            read(&format!("symsrvkit://symbol/cached%2Epdb/{}", id(1))),
            read("symsrvkit://symbol/a%2Fb.pdb/123456789"),
            read("symsrvkit://symbol/a%5Cb.pdb/123456789"),
            read("symsrvkit://symbol/a%00.pdb/123456789"),
            read("symsrvkit://symbol/a.pdb/123456789/x"),
            read("file:///etc/passwd"),
            ("prompts/list", "{}".into()),
            resolve(&exe),
            get("{\"name\":\"setup_ghidra_symbols\"}".into()),
            get("{\"name\":\"explain_cache_state\"}".into()),
            resolve(&dir.0.join("outside")),
        ],
    );
    let resources = at(&replies[0], "result.resources").as_array().unwrap();
    assert_eq!(resources.len(), 4);
    let template = string(&replies[1], "result.resourceTemplates.0.uriTemplate");
    assert_eq!(template, "symsrvkit://symbol/{file}/{id}");
    let body = |n: usize| string(&replies[n], "result.contents.0.text");
    assert_eq!(num(&parse(body(2).as_bytes()), "entries"), 1);
    assert!(parse(body(3).as_bytes()).get("indexes").is_some());
    assert!(parse(body(4).as_bytes()).get("upstreams").is_some());
    assert!(body(5).starts_with("# The symbol-store protocol"));
    let record = parse(body(6).as_bytes());
    assert_eq!(string(&record, "provenance.source"), "cache");
    for reply in &replies[7..11] {
        assert_eq!(at(reply, "error.code").as_i64(), Some(-32602));
    }
    assert_eq!(at(&replies[11], "error.code").as_i64(), Some(-32002));
    let prompts = at(&replies[12], "result.prompts").as_array().unwrap();
    assert_eq!(prompts.len(), 3);
    for reply in &replies[13..16] {
        assert_eq!(string(reply, "result.messages.0.role"), "user");
    }
    let first = string(&replies[13], "result.messages.0.content.text");
    assert!(first.contains("pe_debug_info"));
    assert_eq!(at(&replies[16], "error.code").as_i64(), Some(-32602));
}

/// The part of `mcp.tools-fetch` that needs no upstream. The row's deadline and byte budget are not built.
#[test]
fn fetch_tools_answer_from_local_and_cache_only() {
    let dir = Dir::new();
    dir.cache_put("a.pdb", 1);
    let exe = dir.file("allowed/a.exe", &image(1, b"C:\\b\\a.pdb"));
    let binary = format!("{{\"path\":{}}}", quoted(&exe));
    let items = format!("[{{\"file\":\"a.pdb\",\"id\":\"{}\"}}]", id(1));
    let binaries = format!("[{binary},{{\"data_base64\":\"AAAA\"}}]");
    let replies = session(
        dir.config(),
        &[
            tool(
                "find_pdb_for_binary",
                &format!("{{\"binary\":{binary},\"also_image\":true}}"),
            ),
            upload("find_pdb_for_binary", "binary", &image(5, b"z.pdb")),
            tool(
                "fetch_symbols",
                &format!("{{\"items\":{items},\"binaries\":{binaries}}}"),
            ),
            tool(
                "fetch_symbols",
                "{\"items\":[],\"upstream\":\"https://example.invalid\"}",
            ),
            tool("fetch_symbols", "{}"),
        ],
    );
    let found = ok(&replies[0]);
    assert_eq!(string(found, "pdb.provenance.source"), "cache");
    let checks = text(at(found, "pdb.provenance.checks"));
    assert!(checks.contains("pe-codeview-match"));
    assert_eq!(string(found, "image.file"), "a.exe");
    assert_eq!(at(found, "image.found").as_bool(), Some(false));
    assert!(found.get("upstream_disabled").is_none());
    let missing = ok(&replies[1]);
    assert_eq!(at(missing, "pdb.found").as_bool(), Some(false));
    assert_eq!(at(missing, "upstream_disabled").as_bool(), Some(true));
    let fetched = ok(&replies[2]);
    assert_eq!(at(fetched, "results").as_array().unwrap().len(), 2);
    assert_eq!(string(fetched, "errors.0.error.code"), "E_NOT_A_PE");
    assert_eq!(num(fetched, "budget.network"), 0);
    assert_eq!(code(&replies[3]), "E_UPSTREAM_DENIED");
    assert_eq!(code(&replies[4]), "E_BAD_ARGUMENT");
    // Nothing above recorded a miss.
    assert!(!dir.0.join("cache").join(".negative").exists());
}

/// An image that declares a debug directory nothing can be read in keeps its headers and `pe_id`, flagged, and is not
/// reported as naming no PDB (`docs/mcp.md`, `pe_debug_info`). A directory over the entry cap is still `E_NOT_A_PE`.
#[test]
fn unreadable_debug_directory_is_flagged() {
    // The debug data directory of `image`: its address at `RVA`, its size four bytes on.
    const RVA: usize = 0x80 + 24 + 160;
    let dir = Dir::new();
    let mut unmapped = image(1, b"a.pdb");
    put32(&mut unmapped, RVA, 0x9000);
    let mut short = image(1, b"a.pdb");
    put32(&mut short, RVA + 4, 8);
    let mut undeclared = image(1, b"a.pdb");
    put32(&mut undeclared, RVA, 0);
    put32(&mut undeclared, RVA + 4, 0);
    let mut over = image(1, b"a.pdb");
    put32(&mut over, RVA + 4, 28 * 65);
    let mut requests = Vec::new();
    for bad in [&unmapped, &short] {
        requests.push(upload("pe_debug_info", "binary", bad));
        requests.push(upload("find_pdb_for_binary", "binary", bad));
        requests.push(tool(
            "fetch_symbols",
            &format!("{{\"binaries\":[{{\"data_base64\":\"{}\"}}]}}", base64(bad)),
        ));
    }
    requests.push(upload("pe_debug_info", "binary", &undeclared));
    requests.push(upload("find_pdb_for_binary", "binary", &undeclared));
    requests.push(upload("pe_debug_info", "binary", &over));
    let replies = session(dir.config(), &requests);
    let unknown = "debug data unreadable: the PDB the image names is unknown";
    let whole = ok(&replies[6]);
    assert_eq!(
        at(whole, "debug_directory_unreadable").as_bool(),
        Some(false)
    );
    for three in replies[..6].chunks(3) {
        let info = ok(&three[0]);
        assert_eq!(string(info, "pe_id"), string(whole, "pe_id"));
        assert_eq!(string(info, "machine"), string(whole, "machine"));
        assert_eq!(at(info, "debug_directory_unreadable").as_bool(), Some(true));
        for name in ["reproducible", "codeview", "debug_entries"] {
            assert!(matches!(at(info, name), Value::Null), "{name}");
        }
        assert!(string(info, "warnings.0").starts_with("debug data unreadable"));
        assert_eq!(code(&three[1]), "E_NOT_FOUND");
        assert!(text(at(&three[1], "result")).contains(unknown));
        let fetched = ok(&three[2]);
        assert_eq!(string(fetched, "errors.0.error.code"), "E_NOT_FOUND");
        assert_eq!(string(fetched, "errors.0.error.message"), unknown);
        assert_eq!(at(fetched, "results").as_array().unwrap().len(), 0);
    }
    // With no directory declared the image is readable and simply names no PDB.
    assert!(matches!(at(whole, "codeview"), Value::Null));
    assert_eq!(code(&replies[7]), "E_NOT_FOUND");
    assert!(text(at(&replies[7], "result")).contains("the image names no PDB"));
    assert_eq!(code(&replies[8]), "E_NOT_A_PE");
    assert!(!dir.0.join("cache").join(".negative").exists());
}

/// Stands for the operator's upstream. `no*.pdb` is a 404, `down.pdb` fails, `busy.pdb` is rate limited and every
/// other name is a PDB of age 1, refused when it is over what the call has left.
#[derive(Debug, Default)]
struct FakeUpstream {
    asked: Mutex<Vec<(String, Instant)>>,
}

impl Upstream for FakeUpstream {
    fn name(&self) -> &'static str {
        "msdl"
    }

    fn fetch(&self, key: &SymbolKey, budget: &Budget) -> Fetch {
        assert!(budget.deadline <= Instant::now() + Duration::from_secs(120));
        let name = key.file.as_str().to_owned();
        self.asked
            .lock()
            .unwrap()
            .push((name.clone(), budget.deadline));
        let content = pdb(1);
        match name.as_str() {
            "down.pdb" => Fetch::Failed(FetchError::Failed),
            // A PDB of another age: downloaded in full, then refused.
            "bad.pdb" => Fetch::Body(Box::new(Cursor::new(pdb(2)))),
            "busy.pdb" => Fetch::Failed(FetchError::RateLimited(Duration::from_secs(9))),
            n if n.starts_with("no") => Fetch::NotFound,
            _ if content.len() as u64 > budget.max_bytes => Fetch::Failed(FetchError::TooLarge),
            _ => Fetch::Body(Box::new(Cursor::new(content))),
        }
    }

    fn requests(&self) -> u64 {
        self.asked.lock().unwrap().len() as u64
    }
}

fn items(names: &[&str]) -> String {
    let items: Vec<String> = names
        .iter()
        .map(|n| format!("{{\"file\":\"{n}\",\"id\":\"{}\"}}", id(1)))
        .collect();
    format!("{{\"items\":[{}]}}", items.join(","))
}

#[test]
fn row_mcp_tools_fetch() {
    let dir = Dir::new();
    let fake = Arc::new(FakeUpstream::default());
    let size = pdb(1).len() as u64;
    let with = |read_only| {
        let mut config = dir.config();
        config.upstream = Some(fake.clone());
        config.upstreams = vec![UpstreamConfig {
            name: "msdl".to_owned(),
            host: "msdl.example".to_owned(),
            user_agent: "symsrvkit/0".to_owned(),
        }];
        // Room for one file of this size in a call, and not for two.
        config.fetch_max_bytes = 2 * size - 1;
        config.read_only = read_only;
        config
    };
    let exe = dir.file("allowed/a.exe", &image(1, b"C:\\b\\bin.pdb"));
    let binary = format!("{{\"path\":{}}}", quoted(&exe));

    // Read-only mode and the lookup tools never ask.
    let replies = session(
        with(true),
        &[
            tool("fetch_symbols", &items(&["a.pdb"])),
            tool("find_pdb_for_binary", &format!("{{\"binary\":{binary}}}")),
        ],
    );
    assert_eq!(
        at(ok(&replies[0]), "upstream_disabled").as_bool(),
        Some(true)
    );
    assert_eq!(
        at(ok(&replies[1]), "upstream_disabled").as_bool(),
        Some(true)
    );
    let replies = session(
        with(false),
        &[
            lookup("a.pdb", 1),
            tool(
                "find_pdb_for_binary",
                &format!("{{\"binary\":{binary},\"fetch\":false}}"),
            ),
        ],
    );
    assert_eq!(replies.len(), 2);
    assert_eq!(fake.requests(), 0);

    let replies = session(
        with(false),
        &[
            tool("find_pdb_for_binary", &format!("{{\"binary\":{binary}}}")),
            tool(
                "fetch_symbols",
                &items(&["a.pdb", "b.pdb", "no.pdb", "down.pdb", "busy.pdb"]),
            ),
            tool("fetch_symbols", &items(&["a.pdb", "no.pdb", "b.pdb"])),
            tool("upstream_status", "{}"),
        ],
    );
    // One deadline for all the items of a call.
    let asked = fake.asked.lock().unwrap().clone();
    assert!(asked[1..6].iter().all(|(_, d)| *d == asked[1].1));
    let found = ok(&replies[0]);
    assert_eq!(string(found, "pdb.provenance.source"), "upstream");
    assert_eq!(at(found, "pdb.found").as_bool(), Some(true));

    let fetched = ok(&replies[1]);
    assert_eq!(string(fetched, "results.0.provenance.source"), "upstream");
    assert_eq!(string(fetched, "results.1.error.code"), "E_TOO_LARGE");
    assert_eq!(at(fetched, "results.2.found").as_bool(), Some(false));
    assert!(at(fetched, "results.2").get("error").is_none());
    assert_eq!(string(fetched, "results.3.error.code"), "E_UPSTREAM_FAILED");
    assert_eq!(string(fetched, "results.4.error.code"), "E_RATE_LIMITED");
    assert_eq!(num(fetched, "results.4.error.retry_after_s"), 10);
    assert_eq!(num(fetched, "budget.network"), 5);
    assert_eq!(num(fetched, "budget.bytes"), size);
    assert_eq!(at(fetched, "upstream_disabled").as_bool(), Some(false));

    // The next call has a new budget; what is cached or known absent is not asked for again.
    let again = ok(&replies[2]);
    assert_eq!(string(again, "results.0.provenance.source"), "cache");
    assert_eq!(string(again, "results.2.provenance.source"), "upstream");
    assert_eq!(num(again, "budget.network"), 1);
    let status = ok(&replies[3]);
    assert_eq!(at(status, "upstreams.0.enabled").as_bool(), Some(true));
    assert_eq!(num(status, "upstreams.0.requests"), 7);
}

#[test]
#[ignore = "row `mcp.http` not built: see ROADMAP.md"]
fn row_mcp_http() {
    panic!("row not built: mcp.http; implement it and remove #[ignore]");
}

/// What was downloaded and then refused is spent all the same.
#[test]
fn row_mcp_tools_fetch_budget_counts_refused_downloads() {
    let dir = Dir::new();
    let fake = Arc::new(FakeUpstream::default());
    let size = pdb(1).len() as u64;
    let mut config = dir.config();
    config.upstream = Some(fake.clone());
    // Room for one file of this size in a call, and not for two.
    config.fetch_max_bytes = 2 * size - 1;
    let replies = session(
        config,
        &[tool("fetch_symbols", &items(&["bad.pdb", "a.pdb"]))],
    );
    let fetched = ok(&replies[0]);
    assert_eq!(string(fetched, "results.0.error.code"), "E_INTEGRITY");
    assert_eq!(string(fetched, "results.1.error.code"), "E_TOO_LARGE");
    assert_eq!(num(fetched, "budget.bytes"), size);
}

/// The advice names what has been built and read.
#[test]
fn row_mcp_tools_client_config_is_current() {
    let dir = Dir::new();
    let replies = session(
        dir.config(),
        &[
            tool("client_config", "{\"client\":\"generic-http\"}"),
            tool("client_config", "{\"client\":\"ghidra\"}"),
        ],
    );
    assert!(string(ok(&replies[0]), "text").contains("symsrvkit serve"));
    let ghidra = text(at(ok(&replies[1]), "unconfirmed"));
    assert!(!ghidra.contains("no Ghidra source was read"), "{ghidra}");
}

/// Ghidra asks for the recorded name case and a lower-case age, which a case-sensitive file system may not match; the
/// HTTP server ignores case, so the advice offers it.
#[test]
fn row_mcp_tools_client_config_offers_ghidra_the_server_where_case_matters() {
    let dir = Dir::new();
    let replies = session(
        dir.config(),
        &[tool("client_config", "{\"client\":\"ghidra\"}")],
    );
    let advice = string(ok(&replies[0]), "text");
    assert!(advice.contains("case-sensitive"), "{advice}");
    assert!(advice.contains("!http://127.0.0.1:8053"), "{advice}");
}

/// With an upstream enabled the server's own fetch tools do contact it, and the notes must not say otherwise.
#[test]
fn row_mcp_tools_client_config_notes_the_enabled_upstream() {
    let dir = Dir::new();
    let advice = |config| {
        let replies = session(config, &[tool("client_config", "{\"client\":\"windbg\"}")]);
        text(at(ok(&replies[0]), "notes"))
    };
    let off = advice(dir.config());
    assert!(off.contains("no upstream is contacted"), "{off}");

    let mut config = dir.config();
    config.upstream = Some(Arc::new(FakeUpstream::default()));
    let on = advice(config);
    assert!(!on.contains("no upstream is contacted"), "{on}");
    assert!(on.contains("fetch_symbols"), "{on}");

    let mut config = dir.config();
    config.upstream = Some(Arc::new(FakeUpstream::default()));
    config.read_only = true;
    let read_only = advice(config);
    assert!(
        read_only.contains("no upstream is contacted"),
        "{read_only}"
    );
}

#[test]
fn an_index_that_overlaps_the_cache_is_refused() {
    let dir = Dir::new();
    let cache = dir.0.join("cache");
    let inside = dir.file("cache/mine.pdb/notes.txt", b"notes");
    // The same folder, one above the cache and one below it.
    for root in [
        cache.clone(),
        dir.0.clone(),
        inside.parent().unwrap().into(),
    ] {
        let mut config = dir.config();
        config.indexes = vec![IndexConfig {
            name: "mine".to_owned(),
            root: root.clone(),
        }];
        let error = serve(config, Cursor::new(Vec::new()), Vec::new()).expect_err("served");
        assert!(error.to_string().contains("overlap"), "{error}");
    }

    let mut config = dir.config();
    config.cache_root = dir.0.join("allowed").join("cache");
    dir.file("allowed/cache/sub/x.pdb", &pdb(1));
    let add = |d: PathBuf| {
        tool(
            "local_index_add",
            &format!("{{\"dir\":{},\"dry_run\":false}}", quoted(&d)),
        )
    };
    let calls = [
        add(dir.0.join("allowed")),
        add(dir.0.join("allowed").join("cache").join("sub")),
    ];
    for reply in session(config, &calls) {
        assert_eq!(code(&reply), "E_BAD_ARGUMENT");
    }
}

#[test]
fn a_fetch_tool_hit_records_the_access() {
    let dir = Dir::new();
    for name in ["items.pdb", "a.pdb", "offline.pdb", "read.pdb"] {
        dir.cache_put(name, 1);
    }
    // Make every entry look unused since 1970.
    for name in ["items.pdb", "a.pdb", "offline.pdb", "read.pdb"] {
        let records = dir.0.join("cache").join(".meta").join(name);
        let record = fs::read_dir(records).unwrap().next().unwrap().unwrap();
        let text = fs::read_to_string(record.path()).unwrap();
        let (before, _) = text.split_once("\"last_access\":").unwrap();
        fs::write(record.path(), format!("{before}\"last_access\":1}}\n")).unwrap();
    }
    let item = |name: &str| {
        let key = lookup(name, 1).1;
        let arguments = parse(key.as_bytes());
        text(at(&arguments, "arguments"))
    };
    let binary = |name: &[u8], fetch: bool| {
        let data = base64(&image(1, name));
        tool(
            "find_pdb_for_binary",
            &format!("{{\"binary\":{{\"data_base64\":\"{data}\"}},\"fetch\":{fetch}}}"),
        )
    };
    let replies = session(
        dir.config(),
        &[
            tool(
                "fetch_symbols",
                &format!("{{\"items\":[{}]}}", item("items.pdb")),
            ),
            binary(b"a.pdb", true),
            binary(b"offline.pdb", false),
            // A read-only tool writes nothing.
            lookup("read.pdb", 1),
            tool("cache_evict", "{\"older_than_days\":1,\"dry_run\":false}"),
            lookup("items.pdb", 1),
            lookup("a.pdb", 1),
            lookup("offline.pdb", 1),
            lookup("read.pdb", 1),
        ],
    );
    assert_eq!(num(ok(&replies[4]), "removed"), 1);
    for (reply, found) in replies[5..].iter().zip([true, true, true, false]) {
        assert_eq!(
            at(ok(reply), "found").as_bool(),
            Some(found),
            "{}",
            text(reply)
        );
    }
}

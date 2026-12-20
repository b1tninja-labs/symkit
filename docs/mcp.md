# The MCP interface

symkit speaks the Model Context Protocol so that a model or a reverse-engineering tool can ask "which PDB belongs to this
binary, and do we have it" without being given a URL to fetch. This is the part of the project the owner asked to be
designed first; the HTTP symbol server is the other front end over the same core.

**Source status.** `primarysource` serves no MCP specification (collections list, 2026-12-20). Everything below about the
protocol itself (JSON-RPC 2.0, the method names, newline-delimited stdio framing, tool annotations, `structuredContent`)
is `unconfirmed (from memory)`; the revision of the specification to target is owner question `own.mcp-rev`; the JSON codec is first-party (`own.json`), since the Rust crates take no third-party
dependency. The tool
design is symkit's own and does not depend on those details beyond: a tool has a name, a description, an input JSON
Schema and an optional output schema; a tool failure is a successful JSON-RPC response whose result has `isError: true`.

## 1. Transports

| Transport | Default | Notes |
|---|---|---|
| stdio | yes | `symkit mcp` reads JSON-RPC messages on stdin and writes only protocol messages on stdout; logs go to stderr. A stray `println!` corrupts the session, so the MCP crate never uses the print macros and a lint (`clippy::print_stdout`) denies them there. |
| streamable HTTP | no | `symkit mcp --http 127.0.0.1:PORT`. Loopback only unless `--bind-nonloopback` is given and a bearer token is set. Validates the `Origin` header against an allow-list and rejects a mismatched `Host` (DNS-rebinding defence). The same listener never also serves the symbol store: the store is a different port. |

The server holds no per-session state that matters (the cache is the state), so stdio and HTTP share one dispatcher.

## 2. Design rules

1. **No tool takes a URL.** The model chooses *what* (a file name and an id, or a binary on an allowed path); the
   configuration chooses *where*. This removes the SSRF class from the model's reach.
2. **No tool takes an arbitrary filesystem path.** Paths are resolved against the allow-read roots (`--allow-read`), after
   symlink resolution; a path outside every root is `E_PATH_DENIED`. A tool that needs a binary the server cannot read
   accepts `data_base64` instead (at most 8 MiB decoded; the PE headers and debug directory are normally in the first
   few KiB).
3. **Reads are free, network and writes are explicit.** `symbol_lookup`, `pdb_info`, `pe_debug_info`, `cache_stats`,
   `local_index_list`, `upstream_status` and `client_config` never touch the network and never write. `fetch_symbols` and
   `find_pdb_for_binary` (with `fetch: true`) may contact an allow-listed upstream and write the cache. `cache_evict`,
   `local_index_add` and `local_index_remove` mutate state and default to `dry_run: true`.
4. **Every answer carries provenance**: where it came from (`local`, `cache`, `upstream`, `negative-cache`), which checks
   passed, the size and the sha256. A tool never says "found" without saying how it knows.
5. **Bounded output.** No tool returns file content; they return metadata and a store-relative path. A result list is
   capped (default 200) and says when it truncated.
6. **Stable, machine-readable errors** in `structuredContent.error.code`; the text content is the same message for a
   human.

Tool annotations: `symbol_lookup`, `pdb_info`, `pe_debug_info`, `cache_stats`, `local_index_list`, `upstream_status`,
`client_config` are `readOnlyHint: true`; `fetch_symbols` and `find_pdb_for_binary` are `readOnlyHint: false`,
`openWorldHint: true`, `idempotentHint: true`; `cache_evict` and `local_index_remove` are `destructiveHint: true`. Hints
are advisory to the client and are not a security control; the server enforces the rules above itself.

## 3. Shared definitions

```json
{
  "$defs": {
    "fileName": {
      "type": "string", "minLength": 1, "maxLength": 255,
      "pattern": "^[A-Za-z0-9._+@$#,() -]+$",
      "description": "A bare file name. No separators, no colon, no leading dot, no '..', no trailing dot or space."
    },
    "symbolId": {
      "type": "string", "minLength": 9, "maxLength": 41,
      "pattern": "^[0-9A-Fa-f]{9,41}$",
      "description": "PDB id: 32 hex GUID digits then the age in hex. PE id: 8 hex TimeDateStamp digits then SizeOfImage in hex. Case-insensitive; returned canonicalised."
    },
    "idKind": { "enum": ["pdb", "pe", "auto"], "default": "auto" },
    "binaryRef": {
      "type": "object", "additionalProperties": false,
      "properties": {
        "path": { "type": "string", "maxLength": 4096, "description": "A path under an --allow-read root." },
        "data_base64": { "type": "string", "maxLength": 11200000, "description": "The binary, or its first part; at most 8 MiB decoded." },
        "name_hint": { "$ref": "#/$defs/fileName" }
      },
      "oneOf": [ { "required": ["path"] }, { "required": ["data_base64"] } ]
    },
    "provenance": {
      "type": "object",
      "required": ["source", "verified", "checks"],
      "properties": {
        "source": { "enum": ["local", "cache", "upstream", "negative-cache", "none"] },
        "index": { "type": "string", "description": "The local index root that held it, when source is local." },
        "upstream": { "type": "string", "description": "The configured upstream name, never a URL taken from input." },
        "verified": { "type": "boolean" },
        "checks": { "type": "array", "items": { "enum": ["msf-magic", "binding-key-match", "pe-codeview-match", "size-cap", "cab-expanded"] } },
        "fetched_at": { "type": "string", "format": "date-time" },
        "negative_until": { "type": "string", "format": "date-time" }
      }
    },
    "symbolRecord": {
      "type": "object",
      "required": ["file", "id", "found", "provenance"],
      "properties": {
        "file": { "$ref": "#/$defs/fileName" },
        "id": { "$ref": "#/$defs/symbolId" },
        "found": { "type": "boolean" },
        "relpath": { "type": "string", "description": "Path relative to the store root; never absolute." },
        "size": { "type": "integer", "minimum": 0 },
        "sha256": { "type": "string", "pattern": "^[0-9a-f]{64}$" },
        "provenance": { "$ref": "#/$defs/provenance" }
      }
    },
    "error": {
      "type": "object", "required": ["code", "message"],
      "properties": {
        "code": { "enum": ["E_BAD_ARGUMENT", "E_PATH_DENIED", "E_NOT_FOUND", "E_UPSTREAM_DENIED", "E_UPSTREAM_FAILED", "E_TOO_LARGE", "E_RATE_LIMITED", "E_INTEGRITY", "E_NOT_A_PE", "E_NOT_A_PDB", "E_DISABLED"] },
        "message": { "type": "string" },
        "retry_after_s": { "type": "integer" }
      }
    }
  }
}
```

## 4. Tools

### `symbol_lookup` (read-only, offline)

Is this file in the local indexes or the cache? Never fetches.

```json
{ "name": "symbol_lookup",
  "description": "Look up a symbol file by name and id in the local indexes and the cache. Does not contact any upstream.",
  "inputSchema": { "type": "object", "additionalProperties": false, "required": ["file", "id"],
    "properties": { "file": {"$ref": "#/$defs/fileName"}, "id": {"$ref": "#/$defs/symbolId"}, "kind": {"$ref": "#/$defs/idKind"} } },
  "outputSchema": { "$ref": "#/$defs/symbolRecord" } }
```

### `pe_debug_info` (read-only, offline)

Parses a PE image's debug directory and returns the CodeView binding and the symbol-server ids of the image.

```json
{ "name": "pe_debug_info",
  "description": "Read a PE image's headers and debug directory: PDB name, GUID, age, TimeDateStamp, SizeOfImage and the two symbol-server ids.",
  "inputSchema": { "$ref": "#/$defs/binaryRef" },
  "outputSchema": { "type": "object", "required": ["pe_id", "machine", "debug_entries"],
    "properties": {
      "machine": { "type": "string" },
      "pe_id": { "$ref": "#/$defs/symbolId" },
      "time_date_stamp": { "type": "integer" }, "size_of_image": { "type": "integer" },
      "reproducible": { "type": "boolean", "description": "A debug entry of type 16 is present; the stamp is a hash, not a time." },
      "codeview": { "type": ["object", "null"],
        "properties": { "format": {"const": "RSDS"}, "pdb_name": {"type": "string"}, "pdb_file": {"$ref": "#/$defs/fileName"},
                        "guid": {"type": "string"}, "age": {"type": "integer"}, "pdb_id": {"$ref": "#/$defs/symbolId"} } },
      "debug_entries": { "type": "array", "items": { "type": "object", "properties": { "type": {"type": "integer"}, "size": {"type": "integer"} } } },
      "warnings": { "type": "array", "items": {"type": "string"} } } } }
```

`pdb_file` is the final path component of the recorded PDB path, validated against `fileName`; the full recorded path is
returned as `pdb_name` for display only and is never used to open anything (it routinely contains the build machine's
paths).

### `pdb_info` (read-only, offline)

```json
{ "name": "pdb_info",
  "description": "Read a PDB's MSF header and PDB information stream: version, GUID, age, size. By store reference or by binary content.",
  "inputSchema": { "type": "object", "additionalProperties": false,
    "properties": { "file": {"$ref": "#/$defs/fileName"}, "id": {"$ref": "#/$defs/symbolId"},
                    "data_base64": {"type": "string", "maxLength": 11200000} },
    "oneOf": [ {"required": ["file", "id"]}, {"required": ["data_base64"]} ] },
  "outputSchema": { "type": "object", "required": ["msf"],
    "properties": { "msf": {"enum": ["big", "small", "invalid"]}, "page_size": {"type": "integer"}, "num_streams": {"type": "integer"},
                    "pdb_version": {"type": "integer"}, "guid": {"type": "string"}, "age": {"type": "integer"}, "pdb_id": {"$ref": "#/$defs/symbolId"},
                    "matches_requested": {"type": "boolean"} } } }
```

`pdb_info` reads a path-less store reference or uploaded bytes only. It deliberately has no `path` input: the
binary-on-disk entry point is `find_pdb_for_binary`.

### `find_pdb_for_binary`

The one tool most agents need: parse the binary, derive the PDB key, resolve it through the lookup order.

```json
{ "name": "find_pdb_for_binary",
  "description": "Parse a PE image's CodeView entry and resolve its PDB through the local indexes, the cache and, if fetch is true, the allow-listed upstreams.",
  "inputSchema": { "type": "object", "additionalProperties": false, "required": ["binary"],
    "properties": { "binary": {"$ref": "#/$defs/binaryRef"}, "fetch": {"type": "boolean", "default": true},
                    "also_image": {"type": "boolean", "default": false, "description": "Also resolve the image itself by pe_id (needs the image on an upstream)."} } },
  "outputSchema": { "type": "object", "required": ["pdb"],
    "properties": { "pdb": {"$ref": "#/$defs/symbolRecord"}, "image": {"$ref": "#/$defs/symbolRecord"}, "pe": {"type": "object"} } } }
```

### `fetch_symbols`

```json
{ "name": "fetch_symbols",
  "description": "Ensure symbol files are in the cache, fetching from allow-listed upstreams. Items are file name and id, or binaries to derive them from.",
  "inputSchema": { "type": "object", "additionalProperties": false,
    "properties": {
      "items": { "type": "array", "maxItems": 64, "items": { "type": "object", "additionalProperties": false, "required": ["file", "id"],
          "properties": {"file": {"$ref": "#/$defs/fileName"}, "id": {"$ref": "#/$defs/symbolId"}} } },
      "binaries": { "type": "array", "maxItems": 64, "items": {"$ref": "#/$defs/binaryRef"} },
      "upstream": { "type": "string", "description": "A configured upstream name; default: all, in order." } },
    "anyOf": [ {"required": ["items"]}, {"required": ["binaries"]} ] },
  "outputSchema": { "type": "object", "required": ["results"],
    "properties": { "results": {"type": "array", "items": {"$ref": "#/$defs/symbolRecord"}}, "budget": {"type": "object", "properties": {"requested": {"type": "integer"}, "network": {"type": "integer"}, "bytes": {"type": "integer"}}} } } }
```

The whole call has one wall-clock deadline and one byte budget (config; defaults 120 s, 512 MiB). An item that would
exceed the budget returns `E_TOO_LARGE` for that item and the rest continue.

### `cache_stats`, `cache_evict`

```json
{ "name": "cache_stats", "description": "Entry count, bytes, hit and miss counters, negative-cache size, rejected-file count.",
  "inputSchema": {"type": "object", "additionalProperties": false, "properties": {}},
  "outputSchema": {"type": "object", "properties": {"entries": {"type":"integer"}, "bytes": {"type":"integer"}, "max_bytes": {"type":"integer"},
    "hits": {"type":"integer"}, "misses": {"type":"integer"}, "negative_entries": {"type":"integer"}, "rejected": {"type":"integer"}, "oldest": {"type":"string","format":"date-time"}}} }

{ "name": "cache_evict", "description": "Evict cache entries by age or to a size. Dry run by default.",
  "inputSchema": {"type": "object", "additionalProperties": false,
    "properties": {"max_bytes": {"type":"integer","minimum":0}, "older_than_days": {"type":"integer","minimum":1},
                   "clear_negative": {"type":"boolean","default":false}, "clear_rejected": {"type":"boolean","default":false},
                   "dry_run": {"type":"boolean","default":true}},
    "anyOf": [{"required":["max_bytes"]},{"required":["older_than_days"]},{"required":["clear_negative"]},{"required":["clear_rejected"]}]},
  "outputSchema": {"type":"object","properties":{"dry_run":{"type":"boolean"},"would_remove":{"type":"integer"},"removed":{"type":"integer"},"bytes_freed":{"type":"integer"}}} }
```

`cache_evict` never touches a local index; it only deletes inside the cache root.

### `local_index_add`, `local_index_list`, `local_index_remove`

```json
{ "name": "local_index_add",
  "description": "Index a directory of PDBs (and optionally images) under an allowed root by reading each file's binding key. Does not copy files.",
  "inputSchema": {"type":"object","additionalProperties":false,"required":["dir"],
    "properties": {"dir": {"type":"string","maxLength":4096}, "name": {"type":"string","pattern":"^[a-z0-9][a-z0-9-]{0,31}$"},
                   "recursive": {"type":"boolean","default":true}, "max_files": {"type":"integer","default":200000,"maximum":2000000},
                   "dry_run": {"type":"boolean","default":true}}},
  "outputSchema": {"type":"object","properties":{"name":{"type":"string"},"scanned":{"type":"integer"},"indexed":{"type":"integer"},"skipped":{"type":"integer"},"errors":{"type":"array","items":{"type":"string"}}}} }

{ "name": "local_index_list", "description": "Configured local indexes with entry counts and last scan time.",
  "inputSchema": {"type":"object","additionalProperties":false,"properties":{}},
  "outputSchema": {"type":"object","properties":{"indexes":{"type":"array","items":{"type":"object","properties":{"name":{"type":"string"},"root":{"type":"string"},"entries":{"type":"integer"},"scanned_at":{"type":"string","format":"date-time"}}}}}} }

{ "name": "local_index_remove", "description": "Forget a local index (never deletes files). Dry run by default.",
  "inputSchema": {"type":"object","additionalProperties":false,"required":["name"],"properties":{"name":{"type":"string"},"dry_run":{"type":"boolean","default":true}}} }
```

An index maps `(lower-cased file, canonical id)` to a path inside the indexed root. Symlinks and junctions are not
followed out of the root; a file whose binding key cannot be read is skipped and counted, not indexed under a guess.

### `upstream_status` (read-only; network only with `probe`)

```json
{ "name": "upstream_status",
  "description": "The configured upstreams: name, allowed host, enabled, last success and failure, counters. With probe, one cheap request each.",
  "inputSchema": {"type":"object","additionalProperties":false,"properties":{"probe":{"type":"boolean","default":false}}},
  "outputSchema": {"type":"object","properties":{"upstreams":{"type":"array","items":{"type":"object",
    "properties":{"name":{"type":"string"},"host":{"type":"string"},"enabled":{"type":"boolean"},"user_agent":{"type":"string"},
                  "last_ok":{"type":"string","format":"date-time"},"last_error":{"type":"string"},"requests":{"type":"integer"},"negative_cached":{"type":"integer"}}}}}} }
```

### `client_config` (read-only, offline)

The "Ghidra helper": emits what a client needs to use this server or the cache directory.

```json
{ "name": "client_config",
  "description": "Produce client configuration: a WinDbg _NT_SYMBOL_PATH, or the layout and steps for adding the cache as a Ghidra symbol server directory.",
  "inputSchema": {"type":"object","additionalProperties":false,"required":["client"],
    "properties":{"client":{"enum":["windbg","ghidra","generic-http"]},"local_cache":{"type":"string","description":"The client's own cache directory, for windbg."}}},
  "outputSchema": {"type":"object","required":["client","text"],
    "properties":{"client":{"type":"string"},"text":{"type":"string"},"symbol_path":{"type":"string"},"store_root":{"type":"string"},
                  "layout":{"enum":["one-tier","two-tier"]},"notes":{"type":"array","items":{"type":"string"}},"unconfirmed":{"type":"array","items":{"type":"string"}}}} }
```

The `unconfirmed` array lists every statement in the answer that rests on `docs/protocol.md` rows tagged `[U]`, so that
an agent relaying the instructions can relay the doubt with them.

## 5. Resources

| URI | MIME | Content |
|---|---|---|
| `symkit://cache/stats` | `application/json` | the `cache_stats` result |
| `symkit://indexes` | `application/json` | the `local_index_list` result |
| `symkit://upstreams` | `application/json` | the `upstream_status` result without a probe |
| `symkit://symbol/{file}/{id}` | `application/json` | a `symbolRecord` for one key (template), offline; never the file bytes |
| `symkit://docs/protocol` | `text/markdown` | this project's `docs/protocol.md` |

No resource returns a symbol file. A PDB is tens to hundreds of MiB, and an agent that needs a symbol *value* should be
given a tool that reads PDB streams, which is out of scope here (`Non-goals`).

## 6. Prompts

| Name | Arguments | Purpose |
|---|---|---|
| `resolve_symbols_for_binary` | `path` | A short procedure: `pe_debug_info`, then `find_pdb_for_binary`, then report provenance and any `E_INTEGRITY`. |
| `setup_ghidra_symbols` | none | Calls `client_config` for `ghidra` and walks the user through it, repeating the `unconfirmed` list. |
| `explain_cache_state` | none | `cache_stats` and `upstream_status`, summarised, with eviction suggestions as a dry run. |

## 7. Security rules specific to this interface

- The server never forwards a model-supplied string into a URL, a command line, or a path outside a root.
- Tool results quote file names from PDB paths and upstream responses; those are data. The server marks them as such
  (they are only ever in typed fields, never in `description` text) so that an instruction planted in a PDB path is not
  presented as server prose.
- A per-session and a global token bucket bound `fetch_symbols` (default 30 network fetches a minute, 4 in flight).
  A refused call returns `E_RATE_LIMITED` with `retry_after_s`.
- Mutating tools can be disabled wholesale with `--read-only-mcp`; they then return `E_DISABLED`.
- Nothing is logged that a caller supplied other than the file name, the id and the outcome; `data_base64` is never logged.

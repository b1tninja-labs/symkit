# The symbol-store protocol, as researched

Researched 2026-12-20. Every statement carries one of three tags, and nothing untagged is a claim:

- **[C]** confirmed in a document `primarysource` serves, cited by ref (`msdocs:`, `RFC`).
- **[W]** read on a Microsoft Learn page through the web fetch tool, not through `primarysource`: lower grade, cited by URL
  and `updated_at` (see `sources.md`).
- **[U]** `unconfirmed (from memory)`. It may be right; no row may be marked `[ok]` on it until a source is read
  or a measurement against a real server is recorded in `sources.md`.

**Headline finding:** `primarysource` serves no page about symbol stores, symbol servers, pointer files or SymStore
(`msdocs` holds the PE and PDB pages only; `openspecs` holds no `[MS-CAB]`; searched 2026-12-20). The wire layout
below is therefore mostly **[U]**. The integrity checks (PE debug directory, PDB binding key) are **[C]**.

## 1. Request layout

| # | Statement | Tag |
|---|---|---|
| 1 | A symbol store is addressed `/<file name>/<id>/<file name>`; the file name appears twice, the id is a directory. | [U] |
| 2 | The public server is `https://msdl.microsoft.com/download/symbols`; a client path is `srv*<cache>*<url>`; `srv*<url>` alone is uncached; `cache*<dir>;srv*<url>` caches to a named directory. | [W] `symbol-path` (updated_at 2025-11-07) |
| 3 | An HTTP symbol store is read-only, is served as static files with MIME type `application/octet-stream`, and cannot be a downstream store in a chain. | [W] `http-symbol-stores` (2025-07-18) |
| 4 | Microsoft ships a caching proxy for self-hosted stores (SymProxy, an IIS ISAPI filter) that fetches from "preconfigured upstream symbol stores" and caches locally. This is prior art, not Microsoft's policy on the public server. | [W] `http-symbol-stores` |
| 5 | Client-side local search order for a directory `C:\Dir1`: `C:\Dir1\symbols\dll`, then `C:\Dir1\dll`, then `C:\Dir1`. symkit does not implement this order; it is recorded to keep the store layout from being confused with it. | [W] `symbol-path` |

## 2. Ids

| # | Statement | Tag |
|---|---|---|
| 6 | PDB id = the PDB's GUID as 32 hex digits, uppercase, no dashes, followed by the age in hex with no padding. | [U] |
| 7 | The GUID text is the in-memory field order of a Windows GUID (a 4-byte, two 2-byte, then 8 single bytes), so the first three groups are byte-swapped relative to the on-disk byte order of a PDB's `unique_guid` read as 16 plain bytes. The conversion is a test row, not a comment. | [U]; the field is [C] below |
| 8 | PE image id = `TimeDateStamp` as 8 hex digits, zero-padded, uppercase, followed by `SizeOfImage` in hex, unpadded (lowercase in the examples remembered). | [U] |
| 9 | `TimeDateStamp` is a field of the COFF file header and `SizeOfImage` of the optional-header Windows-specific fields. | [C] `msdocs:pe-format§coff-file-header-object-and-image`, `§optional-header-windows-specific-fields-image-only` |
| 10 | A reproducible-build image (debug type 16) fills date/time fields with a hash of the content, so the stamp is not a time. The id is still formed from the header fields as stored. | [C] `msdocs:pe-format§debug-type` |

**symkit policy:** accept an id in any case, normalise to one canonical form on the way in, and compare case-insensitively
on the store (a Windows file system is case-insensitive; Linux is not). The canonical form is a decision recorded as
`proto.id-canonical` in `ROADMAP.md`; it must be measured against the public server before the upstream rows go `[ok]`.

## 3. Compressed variants, pointer files, administration files

| # | Statement | Tag |
|---|---|---|
| 11 | A store may hold `file.pd_`, `file.dl_`, `file.ex_`, `file.sy_` (the last character of the extension replaced by `_`) instead of the file; a client asks for the real name first and the `_` name second. | [U] |
| 12 | The `_` file is a Microsoft Cabinet containing the one original file. | [U] |
| 13 | The cabinet container is the 1997 "Microsoft Cabinet Format" chapter; there is no current `[MS-CAB]` document, and the `[MS-OXPROTLP]` listing calls it archived. MSZIP is `[MS-MCI]`. The workspace reader is `cabread` (`members`, `member`, `MAX_MEMBER_SIZE`), which cites those pages itself. | [C] `openspecs` search 2026-12-20 finds `[MS-OXPROTLP]` and `[MS-MERX]` mentions only; `cabread/docs/sources.md` |
| 14 | `file.ptr` is a small text file naming where the real file lives (a path, a UNC share or a URL), served in place of the file. | [U] |
| 15 | `000Admin` holds `server.txt`, `history.txt` and `refs.ptr`; `index2.txt` marks a two-tier store; `pingme.txt` at the root answers "is this a symbol store". | [U] |

**symkit policy:** a `.ptr` is never followed. It is read, validated as text of at most 1 KiB, and either mapped to a
store-relative path under an allow-list or refused. Following a pointer to a UNC path or a URL is an SSRF and a
credential-leak vector (NTLM to an attacker's share) and is a non-goal.

## 4. HTTP behaviour a client expects

The HTTP rows are **[C]** from the RFCs; which of them Microsoft's server actually exhibits is **[U]** until measured.

| # | Statement | Tag |
|---|---|---|
| 16 | `HEAD` is `GET` without content, the same header fields. | [C] RFC 9110 §9.3.2 |
| 17 | A server that supports ranges may ignore a `Range` header field; a 206 carries `Content-Range`. symkit serves single byte ranges from a file it holds and ignores `Range` otherwise. | [C] RFC 9110 §14.2 (the 206 section number is [U]) |
| 18 | `404` says the origin found no current representation; it carries no promise of permanence. symkit's negative cache is its own TTL, not a claim about the origin. | [C] RFC 9110 §15.5.5 |
| 19 | Redirection is a 3xx with `Location`; 302 is "Found". A 404 is heuristically cacheable; heuristic freshness is a cache's own choice. | [C] RFC 9110 §15.4; RFC 9111 §4.2.2 |
| 20 | The public server answers 302 to a storage host for a file it has; the storage host's name is not stable. | [U] |
| 21 | Clients send `Microsoft-Symbol-Server/10.0.0.0` as `User-Agent`. | [U] (the task brief states it; no source read) |
| 22 | The public server is not meant to be browsed in a web browser. | [U] |

**symkit policy:** upstream requests send the symbol-client agent string, configurable, never a browser string. A
redirect from the upstream is followed only to a host on the allow-list (suffix match on a dotted label boundary, scheme
`https`, at most 3 hops, no credentials forwarded); the storage host is a configuration entry the owner confirms, not a
default baked in from memory.

## 5. Integrity: what a returned file must satisfy

| # | Statement | Tag |
|---|---|---|
| 23 | A PE debug directory entry is `Characteristics`, `TimeDateStamp`, `MajorVersion`, `MinorVersion`, `Type`, `SizeOfData`, `AddressOfRawData`, `PointerToRawData` (28 bytes). | [C] `msdocs:pe-format§debug-directory-image-only` |
| 24 | `Type` 2 is CodeView; 16 is reproducibility; 17 embedded portable PDB; 19 symbol-file hash. | [C] `msdocs:pe-format§debug-type` |
| 25 | The CodeView record for a PDB 7.0 binding is `RSDS`, a 16-byte GUID, a 4-byte age and a NUL-terminated PDB path. | [U] (the RSDS layout is not in `msdocs`; `pdb-rs` pages search returned no hit) |
| 26 | A PDB is an MSF; the Big MSF magic is the 32 bytes `Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0`; the header then holds `page_size` (a power of 2 from 512 to 65536), `active_fpm`, `num_pages`, `stream_dir_size`. | [C] `msdocs:pdb-msf§msf-file-header` (non-authoritative collection; the same page warns its worked example disagrees with its structure on `big_stream_pages_map`: 0x34, not 0x3C) |
| 27 | The PDB Information Stream is fixed stream 1; its header is `version`, `signature`, `age`, then `unique_guid` for version `PDBImpvVC70` (20000404) and later. That is the binding key. | [C] `msdocs:pdb-pdbi_stream§pdb-information-stream-fixed-stream-1` (non-authoritative collection) |
| 28 | The DBI stream's `age` should equal the PDBI `age`; a tool reads the PDBI value if they differ. | [C] `msdocs:pdb-dbi_stream§age` (search snippet, non-authoritative) |
| 29 | A portable PDB (managed code) is a different container with its own id and is out of the first release. | [U] |

**symkit policy:** a file is served as `verified` only if (a) its first 32 bytes are the MSF magic and (b) the PDBI
binding key equals the requested GUID and age. A file failing (b) is **not** served and **not** cached under that key;
it is quarantined under `cache/.rejected/` with the reason, because a poisoned or mislabelled upstream response must not
become a trusted local answer. Reading the PDBI needs the MSF stream directory, so `pdb.read_binding_key` is a real MSF
reader (page map, stream directory, stream 1) with bounds checks on every count, and not a magic check alone.

## 6. Client integration

| Client | Configuration | Tag |
|---|---|---|
| WinDbg and the Windows debuggers | `_NT_SYMBOL_PATH` = `srv*<local cache>*http://127.0.0.1:<port>`; symkit must answer as a plain HTTP symbol store (rows 1, 3, 11). | [W] syntax; [U] that a loopback `http` URL is accepted without TLS |
| Ghidra | a symbol-server directory in two-tier layout, with `000admin` marker content, added in the PDB analyser's symbol server settings. | [U] (no Ghidra source read; verify against the Ghidra version in use) |

## 7. Terms of use

Not read. The two pages most likely to hold them (`microsoft-public-symbols`, `symbol-stores-and-symbol-servers` on
Microsoft Learn) could not be fetched on 2026-12-20 (the fetch tool refused the URL), and `primarysource` holds neither.
The two pages that were read (`http-symbol-stores`, `symbol-path`) contain no terms, no rate limit and no statement about
caching or redistributing the public server's files. **No statement about what Microsoft permits is recorded here.**
`ROADMAP.md` carries this as an owner-decision row (`own.terms`) that blocks every row that contacts `msdl.microsoft.com`.

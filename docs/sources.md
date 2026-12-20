# Sources

What was read, through what, and when. "Held" means `primarysource` serves it. Today's date for every row is 2026-12-20.

| Document | What symkit takes from it | Held where |
|---|---|---|
| RFC 9110 HTTP Semantics (STD 97) | HEAD §9.3.2, Range §14.2, redirection §15.4, 404 §15.5.5 | `primarysource` `rfc_*`; `rfc_info` read; sections 9.3.2, 15.4, 15.5.5 located by search, 14.2 by search |
| RFC 9111 HTTP Caching (STD 98) | freshness §4.2.1, heuristic freshness §4.2.2 | `primarysource` `rfc_*`; 0 verified errata, 4 on file |
| RFC 9112 HTTP/1.1 (STD 99) | message framing for the server; updated by RFC 9931 | `primarysource` `rfc_*`; 2 verified errata |
| RFC 3986 URI | dot segments, percent-decoding | `primarysource` `rfc_*`; status not re-read today; errata counts taken from the sibling `asyncio-http` shell data data, same day |
| PE Format, Learn `pe-format` (ms.date 2026-09-10, retrieved 2026-12-05) | COFF header, optional header fields, debug directory, debug types | `primarysource` `msdocs:pe-format`. Its own warning: its load-configuration table disagrees with the files. |
| PDB / MSF pages from `microsoft/pdb-rs` (commit 2081a0dd, 2026-08-24, **non-authoritative**) | MSF header and magic, PDBI binding key, DBI age | `primarysource` `msdocs:pdb-msf`, `pdb-pdbi_stream`, `pdb-dbi_stream`. The MSF page warns its worked example disagrees with its structure. |
| Microsoft Cabinet Format (1997, `bb417343`), `[MS-MCI]` MSZIP, LZX | the `_` compressed symbol files | **Not held**; read by the sibling `cabread`, which records it in `cabread/docs/sources.md`. No `[MS-CAB]` exists as a current document (openspecs search 2026-12-20). |
| Microsoft Learn, "Symbol path" (`.../debugger/symbol-path`, updated_at 2025-11-07) | `srv*cache*url` syntax, the `https://msdl.microsoft.com/download/symbols` URL, local search order | **Not held**; read through the web fetch tool, [W]. |
| Microsoft Learn, "HTTP symbol stores" (`.../debugger/http-symbol-stores`, updated_at 2025-07-18) | read-only static HTTP store, MIME type, SymProxy | **Not held**; read through the web fetch tool, [W]. |
| Microsoft Learn, "Microsoft public symbols" and "Symbol stores and symbol servers" | terms of use; store layout; pointer files; ids | **Not read.** The fetch tool refused both URLs on 2026-12-20; not in `primarysource`. |
| Symbol Store Folder Tree, SymStore, SymProxy, Firewalls and Proxy Servers pages | the layout, `000Admin`, `index2.txt`, `refs.ptr`, the user agent | **Not read.** Linked from the pages above; not fetched. |
| Model Context Protocol specification | JSON-RPC methods, stdio framing, tool annotations, structured output | **Not held, not read.** `docs/mcp.md` rests on memory for these. |
| Ghidra documentation (symbol server directory, PDB loader) | the layout Ghidra expects | **Not held, not read.** |
| ECMA-335 portable PDB | managed PDBs | not read; out of the first release |

## Searches that found nothing in `primarysource` (2026-12-20)

`msdocs_search`: "symbol server symstore symbol store directory structure", "SymSrv symbol server HTTP symbol path srv*",
"file.ptr pointer file symbol store", "Microsoft public symbol server msdl.microsoft.com terms of use", "RSDS CodeView PDB
7.0 signature record". `openspecs_search`: "Cabinet file format CFHEADER CFFOLDER CFDATA". `msdocs_info` lists no symbol-store
document and no "searched for and not found" entry for the topic.

**To close the gap**, import into `primarysource` (the owner's step, not this project's): the Learn debugger pages
`microsoft-public-symbols`, `symbol-stores-and-symbol-servers`, `symbol-store-folder-tree`, `symstore`, `symproxy`; the
MCP specification; the Ghidra help for the symbol server and PDB loader. Until then the `[U]` rows of `protocol.md` stay
`[ ]` in `ROADMAP.md`.

## Measurements that would also close rows

The owner's other agent is populating `D:\temp\claude\s\783438191693\scratchpad\symcache` in a two-tier layout. Its
directory names and a sample of its `refs`/`index2`-style files are evidence for the id and layout rows. They were
**not** read or touched here, by instruction.

# Sources

What was read, through what, and when. "Held" means `primarysource` serves it. The date of a row is 2026-12-20 unless it says otherwise.

| Document | What symsrvkit takes from it | Held where |
|---|---|---|
| RFC 9110 HTTP Semantics (STD 97) | HEAD §9.3.2, Range §14.2, redirection §15.4, 404 §15.5.5 | `primarysource` `rfc_*`; `rfc_info` read; sections 9.3.2, 15.4, 15.5.5 located by search, 14.2 by search |
| RFC 9111 HTTP Caching (STD 98) | freshness §4.2.1, heuristic freshness §4.2.2 | `primarysource` `rfc_*`; 0 verified errata, 4 on file |
| RFC 9112 HTTP/1.1 (STD 99) | message framing for the server; updated by RFC 9931 | `primarysource` `rfc_*`; 2 verified errata |
| RFC 3986 URI | dot segments, percent-decoding | `primarysource` `rfc_*`; status not re-read today; errata counts taken from the sibling `asyncio-http` shell data data, same day |
| PE Format, Learn `pe-format` (ms.date 2026-09-10, retrieved 2026-12-05) | COFF header, optional header fields, debug directory, debug types | `primarysource` `msdocs:pe-format`. Its own warning: its load-configuration table disagrees with the files. |
| PDB / MSF pages from `microsoft/pdb-rs` (commit 2081a0dd, 2026-08-24, **non-authoritative**) | MSF header and magic, PDBI binding key, DBI age | `primarysource` `msdocs:pdb-msf`, `pdb-pdbi_stream`, `pdb-dbi_stream`. The MSF page warns its worked example disagrees with its structure. |
| Microsoft Cabinet Format (1997, `bb417343`), `[MS-MCI]` MSZIP, LZX | the `_` compressed symbol files | **Not held**; read by the sibling `cabread`, which records it in `cabread/docs/sources.md`. No `[MS-CAB]` exists as a current document (openspecs search 2026-12-20). |
| `msdocs:symbol-storage-format`, `symbol-store-folder-tree` (updated_at 2025-07-18), `symbol-path`, `microsoft-public-symbols` (2025-11-07), `http-symbol-stores` (2025-07-18), `microsoft-symbol-server-license-terms` (2024-03-18) | store layout, `file.ptr`, `refs.ptr`, two-tier `index2.txt`, `000Admin`, srv syntax, the msdl URL, TLS 1.2+, the license terms | `primarysource` `msdocs`, imported by the `ps-symbols` session; read 2026-12-20 (the first four and the terms page in full) |
| `symstore-transactions`, `symstore-command-line-options` (`/compress`), `configuring-the-registry` (SymProxy), `advanced-symsrv-use` | `000admin` files, compression switch, the `.pd_` request forms | `primarysource` `msdocs`; read 2026-12-23 (of the command-line page, only its Parameters section) |
| `symbol-storage-format`, `symbol-store-folder-tree`, `microsoft-symbol-server-license-terms`, read again | `file.ptr`, `refs.ptr`, the tiers, section 1 of the terms | `primarysource` `msdocs`; read 2026-12-23 |
| `file-system-references-and-symbol-files` | nothing: it is about 8.3 short file names inside symbol files, not about `file.ptr` or `refs.ptr` (those are `symbol-storage-format`) | `primarysource` `msdocs`; read 2026-12-23 |
| `other-symbol-stores`, `using-a-symbol-server` | nothing yet | in `msdocs`; **not re-read** |
| Model Context Protocol specification | JSON-RPC methods, stdio framing, tool annotations, structured output | Not held on 2026-12-20; `primarysource` `mcpspec` serves it since (seen 2026-12-25). **Not read**: `docs/mcp.md` rests on memory for these. |
| Ghidra documentation (symbol server directory, PDB loader) | the layout Ghidra expects | **Read 2026-12-21 from the installed Ghidra 12.0.4 source** (section below). |
| ECMA-335 portable PDB | managed PDBs | not read; out of the first release |

## Searches that found nothing in `primarysource` (2026-12-20)

These searches ran before the `ps-symbols` session's import landed and are **stale for the symbol-store pages** (see the
table above). Still true when run: no `[MS-CAB]` in `openspecs`; no RSDS record layout page in `msdocs`; the user-agent
string was not found by the review either. No MCP specification or Ghidra page was found; the `ps-symbols` session is
importing them and the status is unknown here.

**Still to close** (M0): reading the MCP specification (now served as `mcpspec`), Ghidra's help, the PDB id text form in a Microsoft source, the parts of
the `_` naming rule that `protocol.md` row 11 leaves open, `pingme.txt` in Microsoft's tools, the public server's redirect
and user-agent behaviour, and measurements against the owner's `symcache` (not read).
## Measurements that would also close rows

The owner's other agent is populating `D:\temp\claude\s\783438191693\scratchpad\symcache` in a two-tier layout. Its
directory names and a sample of its `refs`/`index2`-style files are evidence for the id and layout rows. They were
**not** read or touched here, by instruction.

## Measured: PDB ids and ages (2026-12-21)

27 public Windows PDBs (Hyper-V components and the kernel) that another session had downloaded, read in place and
read-only at that session's invitation; nothing was copied or changed. Each sat at `<name>/<GUID><age>/<name>`, the id
taken from the image's debug directory by the session that downloaded it.

- The folder GUID equalled the PDB information stream GUID written `u32`, `u16`, `u16` little-endian then 8 bytes: 27 of 27.
- The folder age was 1: 27 of 27. The DBI header age was 1: 27 of 27.
- The PDB information stream age was 3 (26 files) or 6 (`ntkrnlmp.pdb`). Keying a PDB by it found none of them.
- After keying by the DBI age, `symsrvkit serve` answered a `HEAD` for every PDB then in that folder: 31 of 31 (four had been added
  since the first run, `webauthn.pdb` among them).

## Measured: the public symbol server (2026-12-21)

Ten requests to `https://msdl.microsoft.com/download/symbols`, from symsrvkit's own client (TLS by `tlskit`, the chain
verified by `certpath` against the 150 anchors of Git for Windows' `ca-bundle.crt`), `User-Agent: symsrvkit/0.1.0`. No
redirect was followed and no file was downloaded; the storage hosts were never contacted.

| Request | Answer |
|---|---|
| `GET` of an id that does not exist (twice) | 404, `Content-Length: 0` |
| `GET` of `vmwp.pdb`, `ntdll.pdb`, `kernel32.pdb`, `ntkrnlmp.pdb` | 302, `Content-Length: 0`, `Location` over `https` port 443 |
| `HEAD` of `vmwp.pdb` | 302 |
| `HEAD` of `ntdll.pdb`, `kernel32.pdb`, `ntkrnlmp.pdb` | 405 |

The four `Location` hosts were `vsblobprodscussu5shard85`, `shard21`, `shard61` and `shard66` (same prefix), under
`.blob.core.windows.net`. The default redirect allow-list is that pattern with two digits, or one (below), and nothing else;
another region would be refused and the refused host named on standard error. symsrvkit sends only `GET`.

On 2026-12-24 a `GET` of `msimg32.pdb/FE89CCBEE4EEB87118700101EA62317D1` was redirected to
`vsblobprodscussu5shard5.blob.core.windows.net`, which the two-digit entry refused (502); the one-digit entry was added for it.

`msdocs_search` found no statement of a required `User-Agent` or of the redirect behaviour.

## Measured: first download through the upstream (2026-12-21)

The owner asked for `vmwp.pdb/85752295EA92963A5E5CF350E52748AD1` (the id read from their own `vmwp.exe`) to be fetched
through `serve --upstream msdl`. The redirect was followed, TLS to the blob host validated, the store accepted the file's
GUID and age, and the server returned 200 with 8712192 bytes; a second request was answered from the cache.


## Read: Ghidra's PDB symbol server code (2026-12-21)

Ghidra 12.0.4 PUBLIC, installed at `C:\ghidra_12.0.4_PUBLIC`, read-only, nothing executed. No `primarysource` collection
holds Ghidra material (`msdocs` and `chm` not searched for it beyond the 2026-12-20 search). The cited files are
`Ghidra/Features/PDB/lib/PDB-src.zip` (Java source, entries under `pdb/`), `docs/README_PDB.html` and
`Ghidra/Configurations/Public_Release/data/PDB_SYMBOL_SERVER_URLS.pdburl`. Tag: [C] read in the cited file, [U] not
confirmed.

- [C] An HTTP(S) symbol server is accepted: `HttpSymbolServer.isHttpSymbolServerLocation` matches `(!?)(http(s?)://.*)`;
  a leading `!` marks it trusted. Plain `http://127.0.0.1:<port>` matches. A trailing `/` is appended to the base.
- [C] Settings are Ghidra preferences, not a project option: `PdbSymbolServer.Symbol_Storage_Directory` (one local
  directory, the store that downloads are written to) and `PdbSymbolServer.Symbol_Search_Path` (servers joined by `;`),
  read and written through `Preferences` (`pdb/PdbPlugin.java`). The GUI is File, Load PDB File..., Config.
  `README_PDB.html` names File -> Load PDB File as the download entry.
- [C] An untrusted server is skipped unless the search passes `ALLOW_UNTRUSTED` (`SymbolServerService.find`), so the
  loopback server must be added trusted (`!http://127.0.0.1:<port>`) or the dialog must allow untrusted ones.
- [C] The path asked for is `<name>/<GUID uppercase, no dashes><age lowercase hex>/<name>`, then the same directory with
  the last extension character replaced by `_` (`foo.pd_`). Index level is read from the server: `HEAD index2.txt` gives
  level 2 (`<first two letters lowercase>/<name>/...`), anything else level 1 (`AbstractSymbolServer.detectStorageLevel`,
  `getFileDir`, `getUniqueFileDir`; `SymbolFileInfo.getUniqueDirName`). An old-style PDB id uses an 8-digit hex
  signature in place of the GUID.
- [C] Validity probe: `HEAD /` or `HEAD /pingme.txt`, either answered 200 (`HttpSymbolServer.isValid`). Lookups use
  `HEAD` (200 only counts) then `GET`; the user agent is `Ghidra_HttpSymbolServer_client`; 10 second timeouts.
  A server that answers `HEAD` with 405 or 404 is not found by Ghidra.
- [C] A local store (the Storage Directory) treats `000admin` (lowercase) and `pingme.txt` as the marks of an initialised
  directory, `index2.txt` as level 2, and guesses level 1 or 2 from `*.pdb` subdirectories when they are missing
  (`LocalSymbolStore`). Ghidra writes `pingme.txt` and `000admin` when it creates a store, and `index2.txt` too for level
  2. `000admin` content is not read.
- [C] Neither `pingme.txt` nor `000admin` is required (read again 2026-12-23): a local store is valid if its directory
  exists, and without both markers the level is guessed; a directory where no `.pdb` subdirectory is recognised is
  treated as flat (level 0). Over HTTP a 200 to `HEAD /` is enough without `pingme.txt`.
- [C] Case (2026-12-23): the GUID is upper-cased and the age is lower-case hex (`SymbolFileInfo.getUniqueDirName`); at
  level 2 the two-letter folder is lower-cased and the file name is not (`AbstractSymbolServer.getFileDir`), so a
  case-sensitive store can miss a file.
- [U] Ghidra's help is reported by another session to differ from this code (a `ghidrahelp` collection, tag
  `Ghidra_12.2_build`, merged in `primarysource` but not served by the server running on 2026-12-23). The help was not
  read here, and the code read is 12.0.4, not 12.2.
- [C] `.ptr` is not mentioned anywhere under `pdb/symbolserver`: a `file.ptr` is not followed.
- [C] Well-known list shipped: `https://msdl.microsoft.com/download/symbols/` plus two others (`.pdburl` file).
- [U] Redirect handling (`ghidra.net.HttpClients`, in the Framework jar, not read) and proxy settings.
- [U] Whether the PDB analyser itself, as opposed to the Load PDB File dialog, consults the search path at import time
  without a click, and where `Preferences` stores the two values on this machine (the user settings directory). Partly
  answered for headless analysis on 2026-12-22 ("Measured: Ghidra headless through the proxy", below).
- [U] Whether 12.0.4's parser needs `msdia140.dll` (`README_PDB.html` says the native `pdb.exe` does; it also says a
  pure Java reader is coming, and the source holds a `pdb2/pdbreader` package).

## Measured: Microsoft's own clients (2026-12-22)

`symsrvkit serve` (build `e92fe82`) on `127.0.0.1:8057`, an empty cache, the read-only `hv` index, no upstream. The clients were
pointed at a recording TCP relay on 8058 (the server keeps no request log; the relay rewrote `Host` to the bind address,
because `Host: 127.0.0.1:8058` is answered 400 by the rebind check, which is correct). Symbol path
`SRV*<empty dir>*http://127.0.0.1:8058`. Client build 10.0.28000.2270 (Windows Kits 10 Debuggers x64).

| Client | What it sent, in order | Result |
|---|---|---|
| `symchk C:\Windows\System32\vmwp.exe /s ...` | `GET /index2.txt` (404), then `GET /vmwp.pdb/85752295EA92963A5E5CF350E52748AD1/vmwp.pdb` | 200, 8712192 bytes saved under `vmwp.pdb\<id>\`; `PDB Matched: TRUE`. A zero-byte `pingme.txt` was created locally and never requested. |
| `cdb` on `hostname.exe`, `.reload /f vmwp.exe=140000000,38f000` | `GET /index2.txt` (404); `ntdll.pdb/<id>/ntdll.pdb`, then `ntdll.pd_`, then `file.ptr` (all three 404, ntdll is not in the index); then the `vmwp.pdb` GET as above | `lm` showed `(pdb symbols)` from the downloaded file; `x vmwp!*Main*` listed `__scrt_common_main_seh`. |

Every request was `GET`; no client sent `HEAD`, a `Range`, or a request for `pingme.txt`. Headers on each:
`Accept-Encoding: gzip`, `X-TFS-FedAuthRedirect: Suppress`, `Accept: application/msfz0, */*;q=0.9`,
`User-Agent: Microsoft-Symbol-Server/10.0.28000.2270`, `Connection: Keep-Alive`, `Cache-Control: no-cache`. Case was kept
as in the image's debug directory (upper-case id, lower-case `vmwp.pdb`). symsrvkit ignored `Accept` and `Accept-Encoding`
and served the plain PDB, which both clients accepted. A loopback `http` URL needed no TLS (`docs/protocol.md`
section 6). The probe order for a missing PDB is `.pdb`, `.pd_`, `file.ptr`.

Not done: step 3 (no downloads from the public server). `vmms.pdb` and `vmcompute.pdb` are already in the index, so no
file was missing. Mismatches: the server has no request log (ROADMAP `cli.request-log`). `!lmi` printed "Cannot read Image
header" only because the module was a synthetic reload on a stand-in process, not a symsrvkit fault.

## Measured: Ghidra headless through the proxy (2026-12-22)

Ghidra 12.0.4 `analyzeHeadless` importing `C:\Windows\System32\vmwp.exe`, against `symsrvkit serve --upstream msdl` on a
loopback port. The server was added as a trusted `http://127.0.0.1:<port>`. Manual runs read from Ghidra's own logs; no
test repeats them.

| Run | Symbol server set up by the pre-script as | Proxy cache | Result |
|---|---|---|---|
| 1 | the two `PdbSymbolServer.*` preferences | cold | no PDB: "Skipping PDB processing: failed to locate PDB file in configured locations". The proxy was still downloading from Microsoft when the run ended. |
| 2 | the same preferences | warm | no PDB: saving the download failed, `java.io.IOException: Unsupported` from `SameDirSymbolStore.putStream` |
| 3 | a `SymbolServerService` saved with `PdbPlugin.saveSymbolServerServiceConfig` | warm | the PDB was downloaded, stored, parsed and applied |

- In run 3 the PDB Universal analyzer fetched `vmwp.pdb/85752295EA92963A5E5CF350E52748AD1/vmwp.pdb` (8712192 bytes) through
  the proxy into its local symbol store. The stored file and the proxy's cached file have the same SHA-256
  (`2d651910a37f6bbe0694293135eb64bedda50aef14f3d572c524aaf56dbf3b46`). Analysis succeeded.
- Run 3 also logged many `Could not create Data at address ... (DemangledVariable)` errors from Ghidra's applicator. They
  were not investigated.
- The cause of run 1's failure is **not established**. It used the preference-based setup, which also failed in run 2 with
  a warm cache, so the cold cache cannot be named as the cause, and neither can a timeout.
- Not observed: which requests Ghidra sent (`HEAD`, `GET`, the probes). symsrvkit keeps no request log
  (ROADMAP `cli.request-log`) and no relay was used.
- Not tried: the GUI (File, Load PDB File...), and any module other than `vmwp`.

The script that worked is in [architecture.md](architecture.md) section 9.

## Measured: slow first fetches were the local DNS client (2026-12-23)

`serve --upstream msdl --timing` (release, and a debug build for two files) and `curl` 8.19.0 on the same machine, each
on a PDB neither had asked for before. Sixteen requests for files, redirects included.

| Fetch | Total | of which name resolution |
|---|---|---|
| proxy, `mspatcha.pdb` | 11.8 s | 11.1 s for the first host |
| proxy, `netutils.pdb` | 11.7 s | 11.1 s for the first host |
| proxy (debug), `samlib.pdb` | 11.9 s | 11.1 s for the first host |
| `curl`, `wimgapi.pdb` | 11.6 s | 11.2 s |
| `curl`, `dbghelp.pdb` | 22.9 s | 22.1 s: both hosts |
| `curl`, `mpr.pdb` | 11.6 s | 11.1 s |
| proxy, `credui.pdb` | 1.7 s | 0.1 s; 1.1 s was the response head |
| proxy (debug), `tbs.pdb` | 0.6 s | 0.1 s |

Apart from resolution, every hop's connection took under 10 ms and its TLS handshake under 180 ms. The resolvers of the
wired adapter did not answer a direct query within 7 s; those of the VPN adapter, up at the time, answered in under
100 ms. A name the operating system had not cached (`example.org` too) then sometimes took 11 s. The delay was in the
machine's DNS client, not in this proxy and not in the server.

# Sibling libraries: fit checks

Which of the workspace's own libraries symsrvkit reuses, at the owner's direction of 2026-12-20. None is published as a
dependency of this repository: each is a path dependency on a sibling checkout (`README.md` lists them).

| Need | Sibling | State |
|---|---|---|
| Symbol keys, PE CodeView record, PDB binding key | `pdbkit` (split out of this repository on 2026-12-22) | used; it takes PE headers from `pekit` |
| HTTPS upstream (`up.client`) | `tlskit`, `tlskit-io`, `certpath`, `certpath-tlskit`, `x509kit`, `pemkit` | used; the glue is `crates/symsrvkit-net/src/trust.rs` |
| HTTP server (`http.*`) | `httpkit` | used; the socket loop is in `symsrvkit-net` |
| JSON for MCP (`mcp.framing`) | `jsoncore` | used |
| SHA-256 for provenance | `cryptokit`, feature `sha2` | used |
| Cabinet reader for `_` files (`resolve.compressed`) | `cabkit` | used |
| ELF build-id, Mach-O UUID (`store.elf-macho`) | none chosen | not built |

## Sibling projects started from these checks (2026-12-20)

The fit checks of 2026-12-20 led to `pekit` extensions and to the new projects `cabkit` and `jsoncore`; all three are now
dependencies, direct or through `pdbkit`. What those checks reported about their unfinished state no longer holds.

## New `primarysource` sources (branch `symkit-sources`, not pushed)

The collections asked for then, among them `mcpspec` and `ghidrahelp`, are served now (seen 2026-12-25). **To do (M0
row):** read them and promote or strike the remaining `[U]` rows of `docs/protocol.md`; the MCP revision to target stays
`own.mcp-rev`.

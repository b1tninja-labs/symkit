# Sibling libraries: fit checks

Read-only checks made on 2026-12-20 by subagents, at the owner's direction to reuse the workspace's own libraries. They
are reports of what the siblings' code and ROADMAPs said, **not verified by the author of this file** and not a
substitute for building against them. Paths are in `D:\code`; none of these crates is published, so each would be a
path or git dependency.

| Need | Sibling | Verdict | What is missing |
|---|---|---|---|
| PE headers, debug directory (`pe.*`) | `pekit` 0.1.0 (`no_std`, no dependencies, bounded by `Limits`) | fits with an extension | no COFF `TimeDateStamp` getter, no debug-directory entry parser or type constants, no RVA-to-offset helper. Extend `pekit`, do not fork. RSDS parsing stays in symkit. Entry points: `Image::parse`, `Headers::size_of_image`, `Headers::directory(6)`. |
| HTTPS upstream (`up.client`) | `tlskit` 0.2.0 (unreleased; TLS 1.3 and 1.2 client engines, `tlskit-io::TcpDriver` blocking driver), `certpath` 0.1.0 (`validate`, `hostname::verify`), `extras/certpath-tlskit` | usable after glue | an `Authenticator` joining `certpath` to `tlskit` (no example found); a caller-supplied trust-anchor bundle (tlskit has no OS store; its platform rows are `[open]`). Interop was loopback only; nothing was tried against a public CDN. |
| HTTP server and plain-HTTP client (`http.*`) | `httpkit` (sans-I/O, no dependencies; `Session`, `FileProvider`, `evaluate_range`, `sanitize_path`, `ClientConnection`) | fits | the caller writes the blocking socket loop; server honours only the first `Range` and `res.range.dos` is `[open]`; client has no TLS, no redirects, no URL parsing, no streaming to disk, `max_body` defaults to 64 KiB (raise it), `exchange` has no deadline. |
| JSON for MCP (`mcp.framing`) | none | write one | no reusable JSON library crate exists. Seeds: `berkit/crates/berkit/tests/common/json.rs` (parser, test-only), `tlskit/tlskit-cli/src/json.rs` (encoder). Needs depth and size limits and strict RFC 8259. |
| SHA-256 for provenance | `cryptokit` 0.1.0, `cryptokit::sha2::sha256`, feature `sha2`, `[ok]` | use it | nothing |
| Cabinet reader for `_` files (`resolve.compressed`) | `wimkit/src/lzx.rs` has LZX for one cabinet chunk only | partial | MSCF parsing, LZX state across CFDATA blocks, MSZIP and inflate are unwritten in Rust; the workspace's full reader is the Python `cabread`. A new project (shell in its own session) when the row is reached. |
| ELF build-id | `vmlinuxkit/src/vmlinux.rs` `KnownNote::GnuBuildId` | lift or rewrite | thin note parser; `elfobjkit` has none |
| Mach-O UUID | none | write | no `LC_UUID` reader anywhere checked |

The search for Rust LZX, inflate and ELF/Mach-O code was per project because whole-workspace greps timed out: a sibling not
named above could still hold some.

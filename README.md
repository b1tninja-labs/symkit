# symsrvkit

Caching symbol-server proxy with an MCP interface: resolves PDBs by GUID and age from local stores, a cache or an allow-listed upstream

Status: in progress, unpublished. The server, the MCP tools and the PDB upstream work; `ROADMAP.md` lists what is open.

A loopback symbol server (the `/<file>/<id>/<file>` store protocol WinDbg and Ghidra speak) that answers from local
indexed PDB directories, then an on-disk cache, then allow-listed upstreams, verifying every file against the key it was
asked for, with an MCP interface so a model can ask which PDB belongs to a binary and receive a verified answer without
supplying a URL. The Microsoft upstream is off unless
`--upstream msdl` is passed, and only on loopback.

| Read this | For |
|---|---|
| [PLAN.md](PLAN.md) | scope, decisions, order of work |
| [ROADMAP.md](ROADMAP.md) | the obligation matrix and the open owner decisions |
| [docs/protocol.md](docs/protocol.md) | the symbol-store protocol, every statement tagged confirmed or unconfirmed |
| [docs/mcp.md](docs/mcp.md) | the MCP tools, resources, prompts and JSON schemas |
| [docs/architecture.md](docs/architecture.md) | layers, lookup order, cache, concurrency, threat model |
| `pdbkit` | the key, PE and PDB code this server depends on (separate repository, `b1tninja-labs/pdbkit`, private) |
| [docs/sources.md](docs/sources.md) | what was read, and what `primarysource` does not hold |

## Build

The manifests take sibling crates by path from `../<repository>`, directly or through another sibling, so these
repositories of `b1tninja-labs` must be cloned beside this one:

- public: `berkit`, `certpath`, `cryptokit`, `httpkit`, `jsoncore`, `pekit`, `pemkit`, `tlskit`, `x509kit`
- private: `cabkit`, `pdbkit`

Without access to the two private ones this repository cannot be built.

## Use

    # not published (own.publish in ROADMAP.md); the name `symkit` was taken on crates.io, hence `symsrvkit`
    cargo run -p symsrvkit-cli -- serve --cache <dir> --index private=<dir>
    cargo run -p symsrvkit-cli -- mcp --cache <dir> --allow-read <dir>
    # fetch missing PDBs from Microsoft; accepts its symbol server license terms (docs/protocol.md section 7)
    cargo run -p symsrvkit-cli -- serve --cache <dir> --upstream msdl [--ca-bundle <pem file>]
    # add --timing for one line per upstream fetch on standard error: file name, id, time of each step

`--upstream` needs trust anchors. Without `--ca-bundle` the CA bundle of Git for Windows at its default install path is
used; where that file does not exist, `--ca-bundle <pem file>` is required.

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.

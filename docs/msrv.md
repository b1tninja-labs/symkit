# MSRV policy

The minimum supported Rust version is **1.85**, declared as `rust-version` in the manifest and mirrored
in `clippy.toml` (`msrv`). It is the first release that supports edition 2024.

- CI runs the checks on stable, and a job `msrv` runs `cargo +1.85 test`, so the claim is tested, not asserted. Both jobs
  need a token for the private sibling repositories and are skipped for a pull request from a fork.
- Raising the MSRV is a minor-version change at best, announced here (there is no changelog file yet), and never silent.
- `rust-toolchain.toml` pins the channel `stable` for development only; it does not set the MSRV.

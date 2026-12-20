# Changelog

## 0.2.0 — Unreleased

- Added bounded TLS record splitting for synthetic offline inputs and tests
  for truncation, invalid offsets, nesting and lossless reassembly.
- Moved atomic execution of matching rules into its own module.
- **Breaking change.** Exhaustive matches on `Action` and `ProgramError`
  must handle the new `TlsRecordSplit` variants. Existing strategy syntax
  and bridge limits are unchanged.

## 0.1.0

- Prepare a standalone package of the existing Rust strategy DSL, model
  engine, censor models, genetic trainer and bounded wire executor.
- Include Rust regression tests, public API tests, doctest and the offline
  `train` example; keep all verification inputs synthetic.
- Bundle project licenses, verified Geneva BSD-3-Clause attribution and
  dependency license notices.
- Record a proposed immutable upstream comparison baseline with explicit
  limits on compatibility claims.
- Keep the Linux AF_PACKET bridge behind the opt-in `live-linux` feature.
- Publish package metadata and API examples under `frivane-geneva` /
  `frivane_geneva`, with a standalone lockfile and repository URL.
- Replace host-derived offload test data with a generated policy fixture and
  use documentation addresses in all synthetic IP/DNS test frames.
- Replace the DNS payload token sample with a synthetic framed response for
  documentation names and addresses; retain token expansion and framing.

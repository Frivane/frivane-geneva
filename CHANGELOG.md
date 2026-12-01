# Changelog

## 0.1.0 — Unreleased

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

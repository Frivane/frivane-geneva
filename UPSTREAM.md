# Upstream comparison baseline

Geneva, by Kevin Bock, George Hughey, Xiao Qiang and Dave Levin:
<https://github.com/Kkevsterrr/geneva> (Python, BSD-3-Clause).

Proposed pinned baseline for future behavior comparisons:
[`61a4a5104641ddbba6dd0526013e85a5be875203`](https://github.com/Kkevsterrr/geneva/tree/61a4a5104641ddbba6dd0526013e85a5be875203).

The historical Rust port did not record an upstream revision. This revision
identifies the verified license snapshot and a proposed comparison baseline;
it does not identify the revision used to write the port.

The complete BSD license at [licenses/geneva/LICENSE](licenses/geneva/LICENSE)
was downloaded from the original repository at that immutable revision:
<https://raw.githubusercontent.com/Kkevsterrr/geneva/61a4a5104641ddbba6dd0526013e85a5be875203/LICENSE>.
Its SHA-256 is
`652b273f3641e36f89a128829d689f212d96becc8b0b9f2ed57b61a31219f73b`.

The Rust tests are native regression and API contract tests. They do not run
Python or establish differential equivalence against the pinned baseline.
Known boundaries to consider in any future comparison:

- The offline `engine::apply::run` chooses the first matching rule. The wire
  `live::program::Program` evaluates all matching trees against the original
  frame and implements stateful gas. These APIs have different contracts;
  offline training does not certify wire execution.
- The offline packet model and censor models are simplified. They do not
  reproduce Scapy, an operating system TCP stack or any deployed censor.
- The bounded wire executor accepts Ethernet/IPv4 images, rejects unsupported
  or malformed inputs, and imposes depth, output and byte budgets. It does
  not offer all upstream protocols or actions, NFQUEUE interception or
  upstream's full strategy execution environment.
- The `__DNS_REQUEST__` payload token expands to a synthetic TCP-framed DNS
  response for `example.test.` and `192.0.2.1`, replacing the upstream sample.
  Literal bytes differ; token expansion and framing are retained.
- Seeded Rust RNG behavior is reproducible for a fixed build and dependency
  set. It is not the Python random stream and need not remain identical
  across dependency upgrades.

A future equivalence claim requires recorded input/output vectors and a
Python comparison against this exact commit, with differences documented.

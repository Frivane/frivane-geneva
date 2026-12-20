# frivane-geneva

A Rust rewrite of Geneva's approach to censorship-circumvention research:
strategy parsing, modeled packet transformations, simulated censors and
seeded genetic training. It also provides bounded execution over
caller-supplied Ethernet/IPv4 frames.

Geneva was created by Kevin Bock, George Hughey, Xiao Qiang and Dave Levin:
[original Python project](https://github.com/Kkevsterrr/geneva), BSD-3-Clause;
[Geneva: Evolving Censorship Evasion Strategies, ACM CCS 2019](https://kevinbock.phd/publication/2019-geneva/).
The upstream license is preserved in [licenses/geneva/LICENSE](licenses/geneva/LICENSE).
This Rust implementation originated in AEGIS and is now a standalone crate
with only registry dependencies. Its tests and example use synthetic inputs.
It includes no traffic captures, deployed-network strategies or field measurements.

```toml
[dependencies]
frivane-geneva = "0.2"
rand = "0.8"
```

```rust
use frivane_geneva::{Strategy, engine::apply::run, packet::model::Packet};
use rand::{rngs::StdRng, SeedableRng};

let strategy = Strategy::parse("[IP:ttl:64]-duplicate(,)-| \\/").unwrap();
let output = run(&strategy, vec![Packet::tcp_data(b"sample")],
                 &mut StdRng::seed_from_u64(7));
assert_eq!(output.len(), 2);
```

Run the offline training example against two censor models:

```sh
cargo run --release --example train -- 20260731
```

The example uses synthetic traffic and opens no sockets. A model success
requires both avoiding detection and delivering the exact intended payload.
It does not demonstrate a bypass of a deployed censor. Search cost grows
with the population, generations and packet expansion.

## API and limitations

- `packet`: packet models, field addressing and packet direction.
- `syntax` and `Strategy`: strategy DSL, action trees and parsing errors.
- `actions` and `engine`: transformations over model values, first matching
  rule per packet, with caller-supplied randomness.
- `censor`: inspection, reassembly and path models; `Censor` allows custom models.
- `evolve`: fitness evaluation, mutation, crossover and genetic search.
- `live::program::Program`: pure bounded frame execution, all matching trees,
  gas counters and malformed-input accounting.
- `live::wire`, `live::guard`, `live::offload`: frame validation and bridge
  admission policies. `live::input` is available with `live-linux` on Unix.

The offline DSL and wire DSL have different supported fields and execution
semantics. Use `Program::parse` to admit a strategy intended for wire images.
Caller-built action trees and training parameters are trusted configuration;
they are not an untrusted-input boundary. See [UPSTREAM.md](UPSTREAM.md) for
the proposed upstream revision and known differences.

## Offline TLS record model

`actions::tls_record_split::SplitPlan` accepts strictly increasing byte offsets
inside one complete plaintext ClientHello record. It checks record and handshake
framing only. It preserves the handshake bytes and any suffix. The input limit
is 65536 bytes and the first record can become at most 16 records.
The offline DSL action `tls_record_split` produces no packet on invalid input.
The byte API returns a typed error. Neither API reassembles TCP streams.
The frame bridge rejects the action even inside another action because it
cannot adjust stream sequence numbers and acknowledgments.

## Safety and the optional bridge

Default features are empty. The library performs no socket I/O and forbids
unsafe Rust. It transforms only values or frames supplied by the caller.

`live-linux` explicitly enables libc and the separate
`frivane-geneva-bridge` executable:

```sh
cargo build --features live-linux --bin frivane-geneva-bridge
```

Running the executable is a separate, explicit operator action. It uses
Linux AF_PACKET raw sockets and requires root in a deliberately isolated
network namespace with two prepared interfaces. It is for controlled lab
traffic. It can modify, duplicate or drop frames and interrupt connectivity.
Do not attach it to production interfaces or traffic without authorization.
No live execution is performed by the training example or the Rust test suite.

The bridge requires finite time (1–900 seconds) and receive (1–100000 frames)
budgets, limits output, rejects unsuitable NIC offload and monitors link and
per-frame metadata. Refusals stop forwarding. These checks do not monitor
all kernel state: changes to XDP/tc, xfrm, addresses or sysctls are outside
the runtime guard. Isolation must be maintained by the operator. There is
a race between the final link notification check and a packet send.

Unsafe code is confined to the binary's libc socket/ioctl boundary and the
integration test's local FIFO setup. It is needed to access Linux UAPI;
the library itself remains safe Rust. On other operating systems the bridge
exits with a Linux-required error.

## Standalone verification

From an unpacked package directory, with a Rust 1.87 or newer toolchain:

```sh
cargo test --all-features
cargo clippy --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
```

Two existing expensive statistical/evolution tests are ignored by default;
their documentation gives explicit commands. Linux bridge tests inspect
local kernel state using nonprivileged control sockets, without starting
the AF_PACKET forwarder. Testing the actual bridge needs a separate,
privileged, isolated Linux harness from the monorepository.

## License

Rust implementation: MIT OR Apache-2.0; see LICENSE-MIT and LICENSE-APACHE.
Geneva's language and approach are attributed in [NOTICE](NOTICE). The complete
upstream BSD-3-Clause license and dependency notices are indexed in
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

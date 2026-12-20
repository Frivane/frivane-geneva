# frivane-geneva/src/actions

Pure packet operations and offline TLS record splitting.

## Contract

Packet operations take explicit randomness where required. The TLS helper works on bytes from a complete first ClientHello record. The bridge rejects this action. IP fragmentation differs from TCP segmentation; sequence numbers and headers must reflect the selected layer. Drop is represented by no output in the engine. A decoy that damages real server delivery cannot be scored as success.

## Key files

- [mod.rs](mod.rs)
- [duplicate.rs](duplicate.rs)
- [fragment.rs](fragment.rs)
- [tamper.rs](tamper.rs)
- [payload.rs](payload.rs)
- [tls_record_split.rs](tls_record_split.rs)

## Development and checks

Run from the repository root:

```sh
cargo test --locked -p frivane-geneva --lib actions
```

The filter names the enclosing module; feature and OS gates can exclude its tests. Confirm the expected tests are present on the supported target.

For dependency features and launch procedures, see [frivane-geneva](../../README.md).

[Parent directory](../README.md)

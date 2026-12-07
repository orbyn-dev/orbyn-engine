# orbyn-translog

The transparency log as pure code: canonical entry and unsigned head encodings
(`entry`, `head`), the RFC 9162 Merkle tree, inclusion and consistency proofs
with their verifiers, an append-only accumulator, and the path-compressed sparse
Merkle map with membership and non-membership proofs and the witness's update
function. It also carries the cosignature, its verification, the witness
threshold rule, and `verify`, the device-side head, progress and account chain
verifier. No IO; the same code runs on the key service and on devices, including
WebAssembly.

## Map modules

| Module | Owns |
| --- | --- |
| `map/proof` | Proof steps and ends, encoding, verification and update |
| `map/tree` | The in-memory reference map and node construction |

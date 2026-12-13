# gemvc/mesh-identity 0.1.1

Patch on 0.1.0. No wire-format change. `gemvc/mesh-contracts` stays `^0.3`.

- The workload verifier rejects a signed proof whose `exp - iat` is longer than 3600 seconds. The signer and the verifier share that limit.
- Replay keys are a SHA-256 of the network id, credential id, and token nonce. The `ReplayGuard` interface is unchanged. In-memory storage is still one process only.
- Request binding rejects every path segment that is `.` or `..`, including `/.`, `/..`, `/payment/.`, and `/payment/..`.

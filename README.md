# gemvc/mesh-identity

RS256 enrollment, membership, workload authentication, and user delegation for GEMVC Mesh. PHP `>= 8.2`, `ext-openssl`, and `gemvc/mesh-contracts` `^0.4.1`.

This package does not serve HTTP, store a registry, or distribute private keys. OpenSSL performs RS256. The package does not implement RSA or SHA-256.

| Document | Contents |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Operational packages depend on this identity foundation |
| [docs/IDENTITY.md](docs/IDENTITY.md) | Enrollment, renewal, workload proofs, request binding, revocation, limits |
| [docs/DELEGATION.md](docs/DELEGATION.md) | Delegator grants, user-delegation statements, grant revocation |
| [docs/CRYPTOGRAPHY.md](docs/CRYPTOGRAPHY.md) | RS256, detached JWS, membership JSON |
| [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) | Contracts this package implements |
| [docs/RELEASE-0.1.3.md](docs/RELEASE-0.1.3.md) | Current candidate notes |
| [docs/RELEASE-0.1.2.md](docs/RELEASE-0.1.2.md) | Previous release notes |
| [docs/adr/ADR-FAST-INTERNAL-TRUST.md](docs/adr/ADR-FAST-INTERNAL-TRUST.md) | Proposed HMAC provider — deferred, not implemented |

Issuer keys and member keys are independent. A key the node generates does not grant membership. The operator authorizer chooses capabilities. A membership signature is not proof that the current caller holds the member private key. Workload authentication checks that key separately.

In-memory challenge and replay stores are process-local. They are not distributed replay protection. This package does not replace TLS, and workload authentication does not replace endpoint or business authorization. Revocation observations must already be network-scoped. This package does not fetch or store them. Operational packages and their limits are recorded in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

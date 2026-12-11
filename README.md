# gemvc/mesh-identity

RS256 trust foundation for GEMVC Mesh. PHP `>= 8.2`, `ext-openssl`, and `gemvc/mesh-contracts` `^0.1`.

Recommended initial version: 0.1.0. This tree is local. It has not been tagged or published.

The package generates RSA keys, checks public keys, signs and verifies detached compact JWS (RS256), and applies the published membership trust policy. It does not enroll members, serve HTTP, or store revocations.

| Document | Contents |
|---|---|
| [docs/CRYPTOGRAPHY.md](docs/CRYPTOGRAPHY.md) | Standards, library choice, signed-payload rules |
| [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) | How this code sits on mesh-contracts 0.1.0 |

OpenSSL performs the RSA operation. This package does not implement RSA, SHA-256, or PKCS#1.

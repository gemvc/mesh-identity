# Contract compatibility

Source of truth: `gemvc/mesh-contracts` 0.1.0 (`598e9135e7f1e87c9bc83bea5fc837cd52d1da35`).

## Implemented

| Published contract | Class |
|---|---|
| `Signer` | `Gemvc\Mesh\Identity\Jws\Rs256Signer` |
| `SignatureVerifier` | `Gemvc\Mesh\Identity\Jws\Rs256SignatureVerifier` |
| `TrustPolicy` | `Gemvc\Mesh\Identity\Trust\MembershipTrustPolicy` |

`MembershipAssessor` is not a new contract. It calls `SignatureVerifier`, `CanonicalMembership::decode`, then `TrustPolicy`.

The trust-policy mapping from mesh-contracts 0.1.0 is implemented as written:

- fresh absence inside `MembershipCredential::covers()` and a matching anchor: `Active`
- fresh absence outside that window: `Expired`
- effective revocation: `Revoked`
- stale revocation information: `StaleRevocation`
- unavailable or unverified revocation information: `RevocationUnavailable`
- anchor mismatch: `Untrusted`

A matching anchor means `algorithm === "RS256"` and `keyId` equals the credential `publicKeyId`. The published credential has no separate issuer key id, so that equality is the only key comparison the type allows. Not-yet-valid instants are `Expired` because the published enum and mapping use that one state for every instant outside the window.

Authorized capabilities are read only after the detached signature verifies, and only returned when the state is `Active`. `CapabilitySet::effective()` remains the contract's intersection. This package does not add capabilities from configuration.

## Not a contract change

No published interface was copied or replaced. `Enrollment`, `WorkloadAuthenticator`, and `UserAuthenticator` are not implemented. Those belong to later phases.

## Limitation that would need a later contract field

A membership signed by an operator key, whose payload names a different member key, verifies against the operator anchor and then evaluates as `Untrusted`. The 0.1.0 credential cannot name both keys.

Smallest correction, not applied: add `issuer_key_id` to `MembershipCredential` and to the membership JSON, and define anchor match as `issuer_key_id === anchor.keyId` while `public_key_id` stays the member key. That is an additive wire field, so it needs a new schema version rather than a silent change to version 1. It is not required for the RS256 checks in this package.

`TrustPolicy` does not fetch revocations and does not prove that an `Effective` record names this credential. The caller supplies the observation. Persistent revocation storage is out of scope.

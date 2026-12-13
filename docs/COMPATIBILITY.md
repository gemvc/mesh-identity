# Contract compatibility

Source of truth for 0.1.3: unpublished `gemvc/mesh-contracts` 0.4.1 (local candidate). This package requires `^0.4.1`. Existing 0.1.2 public APIs remain compatible with contracts `^0.4`. `Enrollment` returns `EnrollmentResult`. Application payload bytes are `ApplicationPayload`. This package does not parse them.

## Implemented

| Contract | Class |
|---|---|
| `Signer` | `Gemvc\Mesh\Identity\Jws\Rs256Signer` |
| `SignatureVerifier` | `Gemvc\Mesh\Identity\Jws\Rs256SignatureVerifier` |
| `TrustPolicy` | `Gemvc\Mesh\Identity\Trust\MembershipTrustPolicy` |
| `Enrollment` | `Gemvc\Mesh\Identity\Enrollment\Rs256Enrollment` |
| `ReplayGuard` | `Gemvc\Mesh\Identity\Replay\InMemoryReplayGuard` |
| `WorkloadAuthenticator` | `Gemvc\Mesh\Identity\Workload\Rs256WorkloadAuthenticator` |
| `DelegatorGrantVerifier` | `Gemvc\Mesh\Identity\Delegation\Rs256DelegatorGrantVerifier` |
| `UserDelegationIssuer` | `Gemvc\Mesh\Identity\Delegation\Rs256UserDelegationIssuer` |
| `UserDelegationVerifier` | `Gemvc\Mesh\Identity\Delegation\Rs256UserDelegationVerifier` |
| `GrantRevocationSource` | `Rs256GrantRevocationDirectory`, `UnavailableGrantRevocationSource` |

`MembershipAssessor` is not a new contract. It parses the payload, calls `SignatureVerifier`, then `TrustPolicy`.

The trust-policy mapping from mesh-contracts 0.2.0 is implemented as written:

- fresh absence inside `MembershipCredential::covers()` and a matching issuer anchor: `Active`
- fresh absence outside that window: `Expired`
- applicable effective revocation: `Revoked`
- unrelated effective revocation: `UnrelatedRevocation`
- stale revocation information: `StaleRevocation`
- unavailable or unverified revocation information: `RevocationUnavailable`
- anchor mismatch: `Untrusted`

The assessor receives the issuer `TrustAnchor` from the caller. That anchor is trusted configuration. The assessor parses the payload first and does not grant capabilities at that step. It then verifies the detached JWS with the configured issuer key. It does not load a key from `issuer_key_id`, `public_key_id`, or the JWS `kid`.

After a valid signature, `issuer_key_id` and the signature key id must both equal the configured issuer. The expected network must equal `network_id`. Validity and revocation then come from `MembershipTrustPolicy`. A matching anchor is RS256 and `issuerKeyId`. Matching `publicKeyId` is not a match and is not proof of possession. Not-yet-valid instants are `Expired`.

An effective revocation applies only through `RevocationRecord::appliesTo()`: the same credential id, instance id, or service id. Anything else is `UnrelatedRevocation`, which is not `Revoked` and not `Active`. Stale and unavailable observations fail closed. Capabilities are returned only for `Active`.

`SignedDocument.schemaVersion` stays 1. Membership JSON uses `membership_version` 2. A 0.1.0 membership object is rejected. This package does not copy the member key id into the issuer.

`UserAuthenticator` is not implemented. End-user authentication stays outside this package. `EnrollmentResult` is returned directly from `enroll()` and `renew()`. The class does not keep a last result.

`TrustPolicy` does not fetch revocations. The caller supplies the observation. The record has no network id. Persistent revocation storage is out of scope.

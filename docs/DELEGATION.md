# User delegation (0.1.3 candidate)

Issuer-signed Delegator Grants and member-signed user-delegation statements. This package does not speak HTTP, does not implement GEMVC library JWT, and does not forward a user bearer token.

Contracts: unpublished `gemvc/mesh-contracts` 0.4.1. Cryptography is the existing RS256 stack (`Rs256Signer`, `Rs256SignatureVerifier`, compact JWS as used by `WorkloadProof`).

## Canonical bytes

| Document | Bytes that are signed | Signature |
|---|---|---|
| Delegator Grant | `DelegatorGrant::canonicalJson()` (sorted keys, no insignificant whitespace) | Detached JWS (`SignedDocument`) with the **membership issuer** key |
| Grant revoke item | `DelegatorGrantRevoke::canonicalJson()` | Detached JWS with the issuer key |
| Grant revocation set | `CanonicalGrantRevocationSet::encode()` | Detached JWS with the issuer key |
| User delegation statement | `UserDelegationClaims::canonicalJson()` | Compact JWS (`gemvc-user-delegation-rs256`) with the **member** key named in the grant |

Verification always checks RS256 over those exact bytes. Matching CanonicalBinding digests are not acceptance.

## Binding

- Statement `bnd`: Profile W (`v2|http|{sha256}`) of the mesh-http 0.2.0 HTTP field list (8 + 2×query pairs).
- Workload proof `bnd` (adapter, not this package): Profile D (`v2|http-delegation|{sha256}`) of those HTTP fields plus `sha256(grant canonical JSON)` plus `sha256(statement canonical JSON)`.

Profile D is not stored in the statement. That would be circular.

## Grant issuance and verification

1. Operator builds a `DelegatorGrant` DTO. That object is not trusted.
2. `Rs256DelegatorGrantAuthority::signGrant()` signs with the configured issuer key. The grant `issuer_key_id` must be that key, not the member key.
3. Destination `Rs256DelegatorGrantVerifier` checks: configured issuer signature, network, grant id and subject identity, stored membership credential id, stored member key id, active membership (including membership revocation), grant validity window, grant revocation **verified absence**.

Empty destination or operation allowlists authorize no hop. Local `DelegationAuthorityPolicy` cannot mint a grant.

An ordinary workload can sign compact JWS. It cannot produce an issuer signature, so it cannot issue an accepted grant.

## Delegation issuance and verification

Issuer (`Rs256UserDelegationIssuer`) requires `VerifiedUserContext` and a **already verified** grant. It copies user id, issuer, roles, and audience from that context. Scope is `RolePermissionMap::intersectWithUser()` then grant `max_permissions`. TTL default 60s, absolute max 300s, and not beyond grant, membership, source user expiry, or policy. Missing source user expiry (`< 1`) is rejected.

Destination (`Rs256DelegatedAuthentication`) verifies the grant, then the statement. There is no fallback to workload-only authorization. `Rs256UserDelegationVerifier` checks member signature, grant/actor binding, membership credential and key, network, destination, operation, Profile W, iat/exp, hop limit 0, and statement replay.

## Grant revocation and key rotation

Grant revocation is independent of membership revoke and of Mesh Sync `ChangeKind::Revoke`.

`Rs256GrantRevocationDirectory` starts as **unavailable**. An unsigned missing file is not verified absence. Load an issuer-signed `CanonicalGrantRevocationSet`. Empty `revokes` with a valid signature and future `fresh_until` is **absent**. Stale, unverified, unavailable, and effective fail closed.

A failed load does not clear accepted knowledge. An older `observed_at` cannot replace a newer set. The same `observed_at` is accepted only for an identical payload. The directory is process-local: after restart it is unavailable until the operator loads the **latest** signed set. Do not load archive files on boot. A newer issuer-signed set that omits a previous revoke is treated as operator un-revoke, not as an older-set rollback.

Membership revocation (`NetworkRevocationSource` not Active) also denies grant verification.

| Event | Effect |
|---|---|
| Issuer key rotation | Old grant signatures fail against the new trust anchor. Re-issue grants. |
| Member key rotation | Grant `subject_public_key_id` must match stored membership. Re-issue the grant for the new key. |
| Credential replacement (new credential id) | Grant subject credential no longer matches the acting workload. Re-issue the grant. |
| Grant renewal | New grant id and validity; old grant expires or is revoked in the grant revocation set. |
| User-session revocation | Not implemented here. Independent of grant and membership revoke. |

## Limits (do not claim more)

- An authorized but compromised delegator may assert false user identities within its grant until grant or membership revoke and statement TTL.
- A Delegator Grant constrains authority. It does not prove the external user authenticated at the destination.
- Destination business authorization and resource ownership remain mandatory.
- Signatures provide authenticity and integrity, not confidentiality.
- Multi-hop delegation is disabled (`hop_limit` 0).

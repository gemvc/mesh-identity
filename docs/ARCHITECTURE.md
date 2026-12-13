# Operational mesh identity

Owner decision, 13 December 2026. Mesh Identity is the transport-independent security foundation of GEMVC Mesh.

## Dependencies

Every operational GEMVC Mesh package depends on both `gemvc/mesh-contracts` and `gemvc/mesh-identity`.

This applies to `mesh-http`, `mesh-registry`, `mesh-aggregator`, `mesh-sync`, `mesh-rabbitmq`, `mesh-kafka`, network-facing mesh-docs functionality, and later operational packages.

`gemvc/mesh-contracts` stays independent of `gemvc/mesh-identity`. Do not add a dependency cycle. A pure contract consumer, an offline tool, or a static documentation generator is exempt when it does not take part in operational network communication. A central identity lookup is not required on every call.

## Duties of an operational package

An operational package reuses this identity and trust model. It authenticates participating workloads, validates membership and the authorized capabilities that apply, and enforces the signature, revocation, and replay checks that apply to that call. Failed verification fails closed. Workload identity stays independent of the transport. The package uses the authentication binding that fits that transport. Business authorization stays separate from workload authentication.

An operational package does not add a second identity system or an unauthenticated bypass.

## Limits

`InMemoryReplayGuard` protects one PHP process. It does not share entries with other workers. Distributed replay storage is a later adapter and is not part of this package.

This package does not replace TLS. Workload authentication does not replace endpoint authorization or business authorization. The operator authorizer remains the only grant of capabilities. Transport-specific bindings belong in the operational package that speaks that transport.

## Payload and binding

`gemvc/mesh-identity` 0.1.3 requires `gemvc/mesh-contracts` `^0.4.1`. Workload authentication from 0.1.2 is unchanged. Application bytes live in `ApplicationPayload`. This package does not parse them. User delegation is documented in [DELEGATION.md](DELEGATION.md).

`RequestBinding::encode()` remains the HTTP version 1 helper. Its string is unchanged and does not cover content metadata. Version 2 digests are built by the transport adapter with `CanonicalBinding`. This package compares the opaque `bnd` value and does not interpret the domain or the fields. A version 2 policy does not accept a version 1 string.

A workload proof on a request does not authenticate the response. The response statement mesh-http must add is specified in mesh-contracts `docs/WIRE.md`. It reuses the existing detached signer. It is not implemented here.

`PayloadStatement` covers command or event identity, the idempotency key, and the payload digest. Assessing membership at the consumer's current time does not prove the producer was authorized when the statement was created. A producer timestamp is not that proof. Trusted publication-time evidence is a later design.

## Deferred

Fast Internal Trust is a proposed optional HMAC-SHA256 provider for an explicitly configured service relationship. It is not implemented. RS256 is the only workload authentication mechanism in this package. Private network placement does not establish identity. The proposal, the controls that would remain mandatory, and the measurements required before any implementation are recorded in [ADR-FAST-INTERNAL-TRUST.md](adr/ADR-FAST-INTERNAL-TRUST.md). Status: **Proposed — Deferred**. This repository has no separate roadmap file. This section is the deferred entry.

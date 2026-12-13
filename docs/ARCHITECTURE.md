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

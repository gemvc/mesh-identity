# ADR: Fast Internal Trust

Status: **Proposed — Deferred**

Date: 13 December 2026

This record preserves a future option. It does not add an authentication provider, a configuration parser, a wire format, or a release.

## What is implemented today

`gemvc/mesh-identity` 0.1.2 authenticates workloads with RS256 only.

Implemented behavior:

- Network enrollment and renewal through `Rs256Enrollment`.
- Proof that the joining node holds the member private key.
- Signed membership credentials. The operator authorizer is the only capability grant.
- Asymmetric workload authentication, scheme `gemvc-workload-rs256`.
- Trust anchors chosen by local configuration. The token header does not select the algorithm.
- Opaque comparison of a transport binding. `RequestBinding` version 1 is unchanged. Version 2 digests are `CanonicalBinding` strings built by the adapter. This package does not interpret the domain or the fields.
- Timestamp limits, including a workload proof lifetime of at most 3600 seconds.
- Process-local replay protection through `InMemoryReplayGuard`.
- Network-scoped revocation observations supplied by the caller. This package does not store them.

A request proof does not authenticate the response. `PayloadStatement` is an asymmetric durable attestation. Assessing membership at the consumer's current time does not prove publication-time authorization. Plain HTTP does not provide confidentiality or TLS server authentication. A private network address is not a workload identity.

HMAC-SHA256 workload authentication is not implemented. Ed25519 is not implemented. No configuration key in this package selects an authentication provider.

## What is proposed

Fast Internal Trust is an optional second provider inside this package. It would authenticate an operational exchange with HMAC-SHA256 when an operator has configured an explicit service relationship and supplied key material for that relationship.

The proposal changes the mechanism used for that exchange. It does not change the identity of the workloads, the membership credential, or the capability model. Both providers would produce the same verified workload context.

RS256 remains mandatory for enrollment, renewal, authority trust, cross-boundary communication, and any operation that needs a signature a third party can verify without holding the signer's secret.

Private network membership, a Docker network, a Kubernetes network, a source IP, or a DNS name would not establish workload identity.

## Motivation

RS256, signed membership, and asymmetric trust are the security foundation. They stay.

High-frequency calls between services that already trust each other inside a controlled private network may later justify a cheaper symmetric check. Typical places are a private Docker network, Docker Compose, a Kubernetes cluster network, a private data center, or an internal application cluster.

The goal would be lower cryptographic CPU use and lower authentication latency. That goal is a hypothesis. This record does not claim a measured improvement.

## Providers

A future mesh-identity may host more than one authentication provider. One identity model stays. The provider is chosen by trusted local policy for that peer relationship.

### RS256

The existing provider remains responsible for:

- Network enrollment.
- Proof of private-key possession.
- Membership issuance and renewal.
- Asymmetric workload authentication.
- Authority trust.
- Cross-boundary communication.
- Operations that need an independently verifiable signature.

RS256 stays fully supported. A future HMAC provider does not remove it and does not become the default.

### HMAC-SHA256

A future optional provider may cover:

- An explicitly authorized internal service relationship.
- High-frequency synchronous communication.
- A preconfigured trusted peer.
- A private-network workload whose relationship key is already provisioned.
- Lower-cost authentication of both the request and the response, where the transport is synchronous.

HMAC would not replace network membership or the trust architecture. It would not grant capabilities. It would not be the default attestation for a durable message or event.

## Manual trusted peers

Operators may later configure trusted service relationships by hand. A future configuration might name:

- Network ID.
- Local service identity.
- Remote service identity.
- Instance identity, or an explicit instance scope.
- Trusted service name.
- IP address, internal DNS name, or Docker service name.
- Allowed CIDR ranges.
- Allowed transport schemes.
- Authentication provider.
- Shared-key identifier and the source of the key material.
- Allowed direction.
- Allowed capabilities and operations, which still cannot exceed membership.
- Credential validity and rotation policy.

Addresses, names, and ranges would be extra restrictions. They are not credentials. A configured peer would not receive permissions beyond installed modules, enabled configuration, and authorized membership.

Parsing would stay independent of any PHP framework. No framework container, environment helper, or routing layer is part of this proposal.

The following blocks are illustrations of the idea. They are not an approved configuration API, and this package does not read them.

```dotenv
MESH_ENABLED=true
MESH_NETWORK_ID=production
MESH_SERVICE_ID=accounting
MESH_IDENTITY_DEFAULT=rs256
MESH_TRUSTED_PEERS_CONFIG=/app/config/mesh-peers.php
```

```php
return [
    'payment' => [
        'authentication' => 'hmac-sha256',
        'address' => 'http://payment:8080',
        'allowed_networks' => ['172.20.0.0/16'],
        'key_id' => 'accounting-payment-v1',
        'secret_file' => '/run/secrets/accounting-payment',
        'allowed_operations' => ['invoice.pay'],
    ],

    'inventory' => [
        'authentication' => 'hmac-sha256',
        'address' => 'http://inventory:8080',
        'key_id' => 'accounting-inventory-v1',
        'secret_file' => '/run/secrets/accounting-inventory',
    ],

    'external-billing' => [
        'authentication' => 'rs256',
        'address' => 'https://billing.example.com',
    ],
];
```

## Shared-key security model

A single secret for the whole mesh network is rejected.

The preferred shape is an independent key for each explicitly authorized service relationship. Compromise of one service then exposes only the relationships that service holds, not unrelated pairs.

A later design should evaluate separate keys for:

- Service A authenticating to Service B.
- Service B authenticating to Service A.
- Request authentication and response authentication, where that split is useful.

Whether those directional keys are required is still open. See [Open decisions](#open-decisions).

If key derivation is introduced later, it must be an established standard such as HKDF, with an explicit domain separation string. A custom derivation algorithm is out of scope.

HMAC-SHA256 key material must be cryptographically secure and at least 256 bits. A human-readable password is not a shared authentication key.

Both holders of a shared key can produce a valid MAC inside that key's scope. HMAC does not give the independent verification that an asymmetric signature gives. A third party that does not hold the key cannot check authorship. Either holder can impersonate the other inside that relationship.

## Secret management

Production key material would come from a trusted source: Docker Secrets, Kubernetes Secrets with the cluster's normal protection, a secret manager, a restricted local file, or an environment variable injected by that source. The configuration should name the source. It should not embed the secret value.

Shared secrets must not be committed to Git, placed in a service manifest, published as registry metadata, written into a membership document, written to logs, or returned in a diagnostic response.

A future implementation would need key identifiers, rotation, a bounded overlap while two key versions are accepted, expiration, revocation, emergency replacement, and a way to contain compromise to one relationship. None of that storage or distribution is built here. This package does not distribute shared keys.

## Security requirements that stay mandatory

Fast Internal Trust would still be authenticated communication. Using HMAC would not remove:

- Trusted workload identity.
- Valid network membership.
- Network isolation.
- Authorized capabilities.
- Endpoint authorization.
- Source and destination binding.
- Payload integrity.
- Protection of interpretation-critical metadata, including media type, parameters, and content encoding.
- Timestamp validation and expiration.
- A unique nonce and replay protection.
- Revocation enforcement.
- An authenticated response when the transport is a synchronous request and response.

Effective capabilities remain the intersection of installed modules, enabled configuration, and authorized membership. A manual peer entry does not grant the network. Business authorization, resource ownership, and tenant isolation stay in the receiving application.

No future option may turn workload authentication off.

## Request and response authentication

A future HMAC provider would use the existing transport-independent binding rules, including `CanonicalBinding` version 2. This record does not define field order or a new wire encoding.

The authenticated input would cover the network, source workload, destination workload, credential identity, key identity, algorithm and version, intended operation, the transport-specific binding, the payload digest, interpretation-critical metadata, the timestamp, the expiration, and a unique nonce.

Application bytes stay outside the security document. JSON, TOON, XML, text, binary, files, and later formats stay opaque. HMAC would authenticate the digest and the metadata, not a parsed body.

On a synchronous request-response transport, the response would be authenticated and bound to that invocation. A valid request MAC does not make the response authentic.

Domains would be explicit so a MAC cannot be replayed across protocols, directions, or from a request into a response. The domain string is an input to the binding. It is not a new protocol.

## Algorithm selection

The provider comes from trusted local policy for that relationship. An unverified token, a JWS `alg` or `kid`, or an incoming header does not choose the algorithm.

A failed RS256 check does not fall back to HMAC. A failed HMAC check does not fall back to RS256 or to any other mechanism. An unsupported, disabled, wrongly scoped, or mismatched provider fails closed. A wrong key identifier, an expired key, or a revoked key fails closed.

## Transport independence

The provider, if built, belongs in mesh-identity. mesh-http and other transport packages would call it. They would not implement a second HMAC authenticator.

Possible later consumers are mesh-http, mesh-registry, mesh-aggregator, mesh-sync, mesh-rabbitmq, and mesh-kafka. Each adapter keeps its own addressing and its own binding fields.

A live HMAC workload check is not a durable message or event attestation. Historical verification, redelivery, and a producer signature that a party without the shared key can check are different problems. Asymmetric payload statements stay the default for those records. HMAC does not replace them unless a later, separate approval says otherwise for a named case.

## HTTP and HTTPS

Both `http` and `https` remain legal. An explicitly authorized private Docker network may use plain HTTP. Authentication stays mandatory on both.

HMAC is not a substitute for TLS. It can authenticate the peers that hold the relationship key and can detect modification of the authenticated components. It does not encrypt the transport, authenticate a TLS server, hide traffic from a passive observer, or prove authorship to anyone who does not hold the key.

HTTPS remains the right choice wherever confidentiality or TLS server authentication is required. On plain HTTP, an HMAC still does not encrypt the payload.

## Performance evidence required first

HMAC is not assumed to be worth building. Before any implementation approval, the running GEMVC Mesh path must be measured. The comparison is:

- RS256 authentication as implemented.
- HMAC-SHA256 as proposed.
- Ed25519 as a separate asymmetric candidate.

Ed25519 is only a measurement candidate here. It is not selected, and it is not part of 0.1.2. It matters because it might reduce asymmetric cost without letting either peer forge the other's signature.

Measure generation time, verification time, full authenticated request-response latency, requests per second, CPU, peak memory, membership and revocation cost, replay storage cost, key load and cache cost, payload size, and concurrency. Use the same security policy and comparable machines. Keep a cryptographic microbenchmark separate from the full application benchmark. Record hardware, PHP version, the cryptographic library and its version, the runtime, and the method.

No performance number is claimed in this record.

## Implementation prerequisites

Implementation may be considered only after all of the following:

1. mesh-http is completed and validated.
2. Authenticated transport performance has been measured on that runtime.
3. A concrete performance requirement is demonstrated, not only expected.
4. Compatibility with the published mesh-contracts is reviewed. A contract change needs its own approval.
5. The provider boundary inside mesh-identity is defined.
6. The symmetric threat model in this record is accepted or revised.
7. Key provisioning and rotation owners are named.
8. Replay and revocation guarantees of the current workload path are preserved.
9. The project owner approves the implementation.

Prefer `hash_hmac()` and `hash_equals()`. Do not add a dependency for this algorithm. Do not create a second security stack beside the current identity package. Keep the package independent of mesh-http and of `gemvc/library`.

## Future acceptance criteria

A later implementation, not this change, would have to show:

- Authentication succeeds only for an explicitly authorized peer.
- The result is the same kind of verified workload context RS256 produces today.
- The MAC is bound to the shared-key identifier for that relationship.
- A wrong key, an unauthorized service, a wrong network, and a wrong destination are rejected.
- Changed payload bytes and changed authenticated metadata are rejected.
- An expired proof and a replayed proof are rejected.
- A revoked credential and a revoked key are rejected.
- Algorithm substitution and either fallback direction are rejected.
- Keys from unrelated peer relationships do not verify each other.
- The response is authenticated and bound to the request.
- Rotation accepts only the intended overlap and then rejects the retired key.
- Existing RS256 enrollment, membership, and workload authentication still pass.
- The measured cost is lower on the workload that justified the work.
- PHP 8.2 remains supported, and PHPStan level 9 reports no errors.

No tests for this provider are added with this record.

## Open decisions

These are not decided:

- Whether measurements will justify HMAC at all.
- Whether Ed25519 meets the same latency goal without a shared secret, and whether HMAC is still wanted if it does.
- One key per relationship, or separate keys per direction and per request or response.
- Whether any key is derived, and if so the HKDF salt, info string, and root-secret owner.
- How long two key versions overlap, who publishes the next key, and how emergency replacement reaches only the affected pair.
- The configuration schema. The examples above are not an API.
- Whether a relationship names one instance, a list of instances, or every instance of a service.
- How the shared-key identifier is bound to the membership credential without placing secret material in that credential.
- The replay identity for an HMAC proof. Today's guard is one process. Distributed storage is a separate later adapter.
- The provider interface: types, errors, and where policy is read. It must not be a bypass around `Rs256WorkloadAuthenticator`.
- Whether any named durable path may use HMAC. The default remains an asymmetric `PayloadStatement`.
- The `CanonicalBinding` domain name and field order a future adapter would use. Defining them is a contract and wire decision, and it is not made here.

## Explicitly deferred

Deferred with this record: HMAC authentication, Ed25519, provider selection, peer configuration parsing, shared-key storage, key distribution, key rotation, distributed replay storage, response MAC construction, and any change to mesh-contracts or to a transport package.

Current releases stay RS256-only. This record is not a release note for 0.1.2 and does not authorize a new tag.

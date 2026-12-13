# Enrollment and workload identity

No HTTP server is involved. The operator supplies an authorizer, a revocation source, and a clock. `Rs256Enrollment` returns `EnrollmentResult` only after proof of possession, authorization, and a signature whose payload is `CanonicalMembership::encode($credential)`.

## Authority and node keys

```php
$authority = RsaKeyPair::generate();
$issuer = Rs256TrustAnchors::create(new KeyId('issuer-2026'), $authority->publicPem());
$node = RsaKeyPair::generate();
$memberKeyId = MemberKeyId::fromPublicPem($node->publicPem());
```

`MemberKeyId` is the lowercase SHA-256 of the SubjectPublicKeyInfo DER. A caller-supplied key id is accepted only when it equals that fingerprint. The issuer public key must be a different key.

## Enrollment

```php
$enrollment = new Rs256Enrollment(
    $authority->privateKey(),
    $issuer,
    $authorizer,          // EnrollmentAuthorizer
    new InMemoryChallengeStore(new InMemoryReplayGuard(), 60),
    new InMemoryMembershipDirectory($issuer),
    $revocations,         // NetworkRevocationSource
    new SystemClock(),
    3600,
);
$challenge = $enrollment->issueChallenge($networkId, $serviceId, $instanceId, $memberKeyId);
$proof = (new Rs256Signer($memberKeyId, $node->privateKey()))->sign($challenge, $memberKeyId);
$result = $enrollment->enroll(new EnrollmentRequest(
    $networkId,
    $serviceId,
    $instanceId,
    $memberKeyId,
    new PublicMaterial($node->publicPem()),
    $challenge,
), $proof);
```

The challenge is a JSON object of at most 256 characters. It contains a SHA-256 of the network, service, instance, member key id, credential id (empty for enrollment), and purpose (`enroll` or `renew`), plus the expiry and a 256-bit nonce. The node signs that exact string. The authority rejects a different identity, a different purpose, an expired challenge, and a second use.

`EnrollmentAuthorizer::grant()` is the only capability list. The request has no capability field. `permitRenewal()` may allow or refuse renewal. It cannot return a larger capability set. Renewal copies the stored capabilities, issues a new credential id, and does not revoke the previous credential.

Verify the result with the configured issuer, not with a key taken from the document:

```php
$assessment = (new MembershipAssessor())->assess(
    $result->document,
    $issuer,
    $networkId,
    $now,
    $revocationForThisNetwork,
);
```

Trust the credential only when the state is `Active`.

## Workload proof

Scheme: `gemvc-workload-rs256`.

Compact JWS: `BASE64URL({"alg":"RS256","kid":"<member-key-id>"}).BASE64URL(payload).BASE64URL(signature)`.

Payload fields, in order: `aud`, optional `bnd`, `dst`, `exp`, `iat`, `ins`, `jti`, `net`, `sub`, `svc`. Times are whole Unix seconds. `jti` is 16 to 128 characters from `[A-Za-z0-9_-]`. The verifier accepts only RS256. It does not choose an algorithm from the header. `exp - iat` must be from 1 to 3600 seconds. The verifier enforces that limit even when the proof was not created by `WorkloadProof::sign()`.

```php
$binding = RequestBinding::encode('POST', 'ledger', '/pay', ['order' => '1'], $body);
$proof = WorkloadProof::sign(
    $node->privateKey(),
    $result->credential,
    'mesh://acme/call',
    new ServiceId('ledger'),
    $now,
    60,
    bin2hex(random_bytes(16)),
    $binding,
);
$context = new WorkloadAuthenticationContext(
    $networkId,
    'mesh://acme/call',
    new ServiceId('ledger'),
    $now,
    $binding,
);
$verified = $authenticator->authenticate($proof, $context);
```

`RequestBinding::encode()` returns:

`v1|{METHOD}|{destination}|{path}|{sha256 of sorted name=value pairs}|{sha256 of the raw body}`

That version 1 string is unchanged. It does not cover media type, media type parameters, or content encoding. Query names are sorted. A path segment of `.` or `..` is rejected, including a final segment such as `/.` or `/payment/..`. A different method, destination, path, query pair, or body is a different string. The authenticator compares that string with `hash_equals` when the context sets `requestBinding`. A proof that contains `bnd` is rejected when the verifier did not ask for a binding. Set the binding whenever the call must be tied to one request.

Binding version 2 is `CanonicalBinding` in `gemvc/mesh-contracts` 0.4.0. The adapter that owns the transport builds the field list, including content metadata, and passes `v2|{domain}|{sha256}` as the opaque string. This package does not read HTTP paths, query, or broker addresses out of that string. A verifier that expects version 2 rejects a version 1 string because the values are different.

The member public key is the PEM stored at enrollment. A key supplied beside the proof is ignored. The returned `VerifiedWorkloadContext` uses the stored network, service, instance, and credential id.

## Replay and revocation

The authenticator gives `ReplayGuard` a SHA-256 of the network id, credential id, and `jti`, not the raw nonce. The same proof cannot be accepted twice. The same nonce on another credential or network is a different key. `InMemoryReplayGuard` and `InMemoryChallengeStore` keep their state in one PHP process. `accept()` checks and records the nonce in one method, with no yield between the check and the write. Another worker or process has an empty store and will accept the same nonce. Do not describe that as distributed replay protection. Replace `ChallengeStore`, `ReplayGuard`, and `MembershipDirectory` when more than one process must agree.

`NetworkRevocationSource` must return an observation already limited to the credential's network. A different network id fails closed. It is not treated as verified absence. Stale and unavailable observations fail closed. This package does not fetch or store revocations. Return `Absent` only after a verified check for that network.

## Production storage

The in-memory classes are for tests and a single local process. A production deployment needs its own `ChallengeStore`, `ReplayGuard`, and `MembershipDirectory` with storage that all workers of that authority or verifier can see. Those replacements are not in this package. Distributed replay storage is an adapter responsibility. Private keys stay in `RsaPrivateKey` and must not be logged or placed in a membership.

Workload authentication does not replace TLS. It does not grant endpoint or business authorization. Transport packages implement their own binding of a workload proof to a request. See [ARCHITECTURE.md](ARCHITECTURE.md).

## User delegation

See [DELEGATION.md](DELEGATION.md). Grant and statement verification reuse RS256. HTTP Profile D and mesh-http integration are not in this package.

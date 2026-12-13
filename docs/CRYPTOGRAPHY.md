# Cryptography

## Library choice

RS256 is RSASSA-PKCS1-v1_5 with SHA-256 (RFC 7518 section 3.3). PHP's OpenSSL extension already performs that operation through `openssl_pkey_new`, `openssl_sign`, and `openssl_verify`. The extension is the production dependency.

These libraries were considered and not added:

| Library | Why it was not added |
|---|---|
| `web-token/jwt-signature` | Implements JWS, including detached payloads, and then calls OpenSSL. The component stack is larger than this package's one algorithm. |
| `lcobucci/jwt`, `firebase/php-jwt` | Build JWT compact serialization, which carries the payload inside the token. The mesh signature is detached. |
| `paragonie/sodium_compat` | Ed25519 and other Sodium algorithms. This package does not implement EdDSA. |

Base64url and the compact JWS framing are encoding (RFC 7515). They are not a signature algorithm.

## Detached JWS

Protected header members are only `alg` and `kid`. The signer writes them as `{"alg":"RS256","kid":"<id>"}` with no extra whitespace.

Signing input, from RFC 7515 section 5.1:

```text
BASE64URL(protected header) || '.' || BASE64URL(payload octets)
```

Wire form stored on `Signature`:

```text
BASE64URL(protected header) || '..' || BASE64URL(signature)
```

The payload octets are the UTF-8 string passed to `Signer::sign`. The signer does not reformat that string. Verification uses the transmitted header segment and those same payload octets. The expected algorithm is `RS256` from this implementation and from the trust anchor. A different `alg` in the header does not select another verifier.

`b64`, `crit`, `jku`, `x5u`, and `x5c` are rejected.

## Keys

Generation uses OpenSSL at 2048, 3072, or 4096 bits. Trust anchors must be RSA public keys of at least 2048 bits. Private keys are rejected by the public parser, including when OpenSSL can see a private exponent. `RsaPrivateKey` redacts debug output and refuses serialization. Exception text does not include the PEM.

## Membership JSON

`CanonicalMembership` is the only membership payload this package accepts. `membership_version` is 2. Keys are in this order:

`authorized_capabilities`, `credential_id`, `instance_id`, `issuer_key_id`, `membership_version`, `network_id`, `not_after`, `not_before`, `public_key_id`, `service_id`.

`public_key_id` is the member key id. `issuer_key_id` is the authority. A 0.1.0 payload has neither `membership_version` nor `issuer_key_id` and is rejected.

Encoding uses `JSON_UNESCAPED_SLASHES` and `JSON_UNESCAPED_UNICODE`, with no extra whitespace. Capability order is the order on the credential. Timestamps are `YYYY-MM-DDTHH:MM:SSZ`. A signature over any other JSON shape is not treated as a membership, even when the signature bytes check.

## Workload proof

A workload proof is a compact RS256 JWS, not a detached membership signature. The same OpenSSL operation signs `BASE64URL(header).BASE64URL(payload)`. The header is still only `alg` and `kid`. The member key signs it. The issuer key signs the membership. No JWT library was added.

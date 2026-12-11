<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Jws;

use Gemvc\Mesh\Contracts\Exception\MembershipRejected;
use Gemvc\Mesh\Contracts\Identity\TrustAnchor;
use Gemvc\Mesh\Contracts\Security\SignatureVerifier;
use Gemvc\Mesh\Contracts\Security\SignedDocument;
use Gemvc\Mesh\Identity\Crypto\Base64Url;
use Gemvc\Mesh\Identity\Crypto\RsaPublicKey;
use Gemvc\Mesh\Identity\Crypto\Rs256;

/**
 * Verifies a detached RS256 JWS against one caller-supplied trust anchor.
 *
 * The expected algorithm is {@see Rs256::NAME}. It is not taken from the protected header.
 * The anchor's key id is the only accepted kid. Header members other than `alg` and `kid` are rejected,
 * so `b64`, `crit`, and embedded keys cannot change the verification rule.
 * The signing input uses the transmitted header segment and the document payload bytes.
 */
final class Rs256SignatureVerifier implements SignatureVerifier
{
    public function verify(SignedDocument $document, TrustAnchor $anchor): void
    {
        if ($anchor->algorithm !== Rs256::NAME) {
            throw new MembershipRejected('Unsupported signature algorithm.');
        }
        $signature = $document->signature;
        if ($signature->algorithm !== Rs256::NAME) {
            throw new MembershipRejected('Unsupported signature algorithm.');
        }
        if ($signature->keyId->value !== $anchor->keyId->value) {
            throw new MembershipRejected('Signature key id does not match the trust anchor.');
        }
        $parts = explode('..', $signature->detachedJws, 2);
        $headerSegment = $parts[0];
        try {
            $headerJson = Base64Url::decode($headerSegment);
            $rawSignature = Base64Url::decode($signature->encodedSignature());
        } catch (\InvalidArgumentException) {
            throw new MembershipRejected('Signature verification failed.');
        }
        $header = json_decode($headerJson, true, 8);
        if (!is_array($header) || array_is_list($header)) {
            throw new MembershipRejected('Signature verification failed.');
        }
        $names = array_keys($header);
        sort($names);
        if ($names !== ['alg', 'kid']) {
            throw new MembershipRejected('Detached JWS protected header must contain only alg and kid.');
        }
        if ($header['alg'] !== Rs256::NAME || $header['kid'] !== $anchor->keyId->value) {
            throw new MembershipRejected('Signature verification failed.');
        }
        $publicKey = RsaPublicKey::fromPem($anchor->publicKey->value);
        $signingInput = $headerSegment . '.' . Base64Url::encode($document->payloadJson);
        $publicKey->verifySha256($signingInput, $rawSignature);
    }
}

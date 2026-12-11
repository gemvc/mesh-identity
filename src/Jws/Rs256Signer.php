<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Jws;

use Gemvc\Mesh\Contracts\Exception\MembershipRejected;
use Gemvc\Mesh\Contracts\Identity\KeyId;
use Gemvc\Mesh\Contracts\Security\Signature;
use Gemvc\Mesh\Contracts\Security\Signer;
use Gemvc\Mesh\Identity\Crypto\Base64Url;
use Gemvc\Mesh\Identity\Crypto\RsaPrivateKey;
use Gemvc\Mesh\Identity\Crypto\Rs256;

/**
 * Detached compact JWS (RFC 7515) using RS256.
 *
 * The signed octets are the UTF-8 payload string, unchanged. This method does not reformat JSON.
 * The JWS signing input is BASE64URL(protected header) || '.' || BASE64URL(payload).
 * The returned compact form omits the payload: BASE64URL(protected header) || '..' || BASE64URL(signature).
 *
 * The private key stays on this object. OpenSSL performs RSASSA-PKCS1-v1_5 with SHA-256.
 */
final readonly class Rs256Signer implements Signer
{
    public function __construct(
        private KeyId $keyId,
        private RsaPrivateKey $privateKey,
    ) {
    }

    public function sign(string $payloadJson, KeyId $keyId): Signature
    {
        if ($keyId->value !== $this->keyId->value) {
            throw new MembershipRejected('Signing key id does not match the requested key id.');
        }
        if ($payloadJson === '' || strlen($payloadJson) > 1048576) {
            throw new MembershipRejected('Signing payload must be 1 byte to 1 MiB.');
        }
        json_decode($payloadJson, true, 64);
        if (json_last_error() !== JSON_ERROR_NONE) {
            throw new MembershipRejected('Signing payload must be JSON.');
        }
        $headerJson = json_encode(
            ['alg' => Rs256::NAME, 'kid' => $this->keyId->value],
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES
        );
        $header = Base64Url::encode($headerJson);
        $signingInput = $header . '.' . Base64Url::encode($payloadJson);
        $detached = $header . '..' . Base64Url::encode($this->privateKey->signSha256($signingInput));

        return new Signature($this->keyId, Rs256::NAME, $detached);
    }
}

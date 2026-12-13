<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Enrollment;

use Gemvc\Mesh\Contracts\Exception\MembershipRejected;
use Gemvc\Mesh\Contracts\Identity\KeyId;
use Gemvc\Mesh\Identity\Crypto\RsaPublicKey;

/**
 * Binds a member key id to the public key itself.
 *
 * The id is the lowercase SHA-256 hex of the SubjectPublicKeyInfo DER.
 * A caller-supplied id is accepted only when it equals this fingerprint.
 */
final class MemberKeyId
{
    public static function fromPublicPem(string $pem): KeyId
    {
        return self::fromPublicKey(RsaPublicKey::fromPem($pem));
    }

    public static function fromPublicKey(RsaPublicKey $key): KeyId
    {
        $body = preg_replace('/-----BEGIN PUBLIC KEY-----|-----END PUBLIC KEY-----|\s+/', '', $key->pem());
        if (!is_string($body) || $body === '') {
            throw new MembershipRejected('Member public key could not be bound to a key id.');
        }
        $der = base64_decode($body, true);
        if (!is_string($der) || $der === '') {
            throw new MembershipRejected('Member public key could not be bound to a key id.');
        }

        return new KeyId(hash('sha256', $der));
    }
}

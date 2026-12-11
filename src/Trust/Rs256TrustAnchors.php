<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Trust;

use Gemvc\Mesh\Contracts\Identity\KeyId;
use Gemvc\Mesh\Contracts\Identity\TrustAnchor;
use Gemvc\Mesh\Contracts\Support\PublicMaterial;
use Gemvc\Mesh\Identity\Crypto\RsaPublicKey;
use Gemvc\Mesh\Identity\Crypto\Rs256;

/** Builds a trust anchor only after OpenSSL accepts the PEM as an RSA public key of at least 2048 bits. */
final class Rs256TrustAnchors
{
    public static function create(KeyId $keyId, string $publicPem): TrustAnchor
    {
        $publicKey = RsaPublicKey::fromPem($publicPem);

        return new TrustAnchor($keyId, Rs256::NAME, new PublicMaterial($publicKey->pem()));
    }
}

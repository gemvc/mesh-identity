<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Crypto;

/** JWA name for RSASSA-PKCS1-v1_5 using SHA-256 (RFC 7518 section 3.3). */
final class Rs256
{
    public const NAME = 'RS256';

    private function __construct()
    {
    }
}

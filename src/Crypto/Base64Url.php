<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Crypto;

/**
 * Base64url without padding, as used by JWS (RFC 7515). This is encoding, not a signature algorithm.
 */
final class Base64Url
{
    public static function encode(string $bytes): string
    {
        $encoded = rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
        if ($encoded === '') {
            throw new \InvalidArgumentException('A JWS segment does not encode an empty value.');
        }

        return $encoded;
    }

    public static function decode(string $segment): string
    {
        if ($segment === '' || preg_match('/^[A-Za-z0-9_-]+$/', $segment) !== 1) {
            throw new \InvalidArgumentException('Invalid base64url segment.');
        }
        $remainder = strlen($segment) % 4;
        if ($remainder === 1) {
            throw new \InvalidArgumentException('Invalid base64url segment.');
        }
        $padded = $segment . str_repeat('=', (4 - $remainder) % 4);
        $decoded = base64_decode(strtr($padded, '-_', '+/'), true);
        if ($decoded === false || self::encode($decoded) !== $segment) {
            throw new \InvalidArgumentException('Invalid base64url segment.');
        }

        return $decoded;
    }
}

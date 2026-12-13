<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Workload;

/**
 * Replay key for one workload proof.
 *
 * The published {@see \Gemvc\Mesh\Contracts\Security\ReplayGuard} accepts one string.
 * This hash binds that string to the network, the credential, and the token nonce
 * so identical nonces in other credentials or networks do not collide.
 * Encoding is canonical JSON with keys `c`, `j`, and `n`, then SHA-256 hex.
 */
final class WorkloadReplay
{
    public static function id(string $networkId, string $credentialId, string $nonce): string
    {
        $encoded = json_encode(
            ['c' => $credentialId, 'j' => $nonce, 'n' => $networkId],
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE
        );

        return hash('sha256', $encoded);
    }
}

<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Delegation;

/**
 * Replay key for one user-delegation statement.
 *
 * Distinct from {@see \Gemvc\Mesh\Identity\Workload\WorkloadReplay}: this hash includes `t`.
 */
final class DelegationReplay
{
    public static function id(string $networkId, string $credentialId, string $tokenId): string
    {
        $encoded = json_encode(
            ['c' => $credentialId, 'j' => $tokenId, 'n' => $networkId, 't' => 'user-delegation'],
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE
        );

        return hash('sha256', $encoded);
    }
}

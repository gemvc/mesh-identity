<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Replay;

use Gemvc\Mesh\Contracts\Exception\ReplayRejectedException;
use Gemvc\Mesh\Contracts\Security\ReplayGuard;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;

/**
 * Single-use nonce memory for one PHP process.
 *
 * A second process, worker, or host has its own empty array and will accept a nonce
 * this process already consumed. This is not distributed replay protection.
 * Entries are not expired. Challenge and token expiry are enforced by the caller
 * before {@see accept()} records the nonce.
 */
final class InMemoryReplayGuard implements ReplayGuard
{
    /** @var array<string, int> */
    private array $acceptedAt = [];

    public function accept(string $nonce, UtcTimestamp $seenAt): void
    {
        if ($nonce === '' || strlen($nonce) > 512) {
            throw new ReplayRejectedException('Replay nonce is invalid.');
        }
        if (isset($this->acceptedAt[$nonce])) {
            throw new ReplayRejectedException('Replay nonce was already accepted.');
        }
        $this->acceptedAt[$nonce] = $seenAt->instant->getTimestamp();
    }
}

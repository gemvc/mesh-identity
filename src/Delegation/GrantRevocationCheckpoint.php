<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Delegation;

use Gemvc\Mesh\Contracts\Delegation\DelegatorGrantRevoke;
use Gemvc\Mesh\Contracts\Identity\TrustAnchor;
use Gemvc\Mesh\Contracts\Security\SignedDocument;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;

/**
 * Durable local grant-revocation knowledge. Not Mesh Sync and not distributed.
 */
interface GrantRevocationCheckpoint
{
    public function restore(TrustAnchor $issuer): ?RestoredGrantRevocation;

    /**
     * @param list<DelegatorGrantRevoke> $tombstones
     */
    public function persist(
        SignedDocument $lastSignedSet,
        CanonicalGrantRevocationSet $freshness,
        array $tombstones,
        UtcTimestamp $highWaterObservedAt,
    ): void;
}

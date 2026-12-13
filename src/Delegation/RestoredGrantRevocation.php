<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Delegation;

use Gemvc\Mesh\Contracts\Delegation\DelegatorGrantRevoke;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;

/**
 * @phpstan-type TombstoneList list<DelegatorGrantRevoke>
 */
final readonly class RestoredGrantRevocation
{
    /**
     * @param TombstoneList $tombstones
     */
    public function __construct(
        public CanonicalGrantRevocationSet $freshness,
        public array $tombstones,
        public UtcTimestamp $highWaterObservedAt,
    ) {
    }
}

<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Enrollment;

use Gemvc\Mesh\Contracts\Identity\MembershipCredential;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;

/**
 * Supplies a revocation observation for one membership.
 *
 * This package does not fetch or store revocations. Return verified absence only
 * when absence was checked for that credential's network. Unknown knowledge must
 * be stale or unavailable, both of which fail closed.
 */
interface NetworkRevocationSource
{
    public function observe(MembershipCredential $credential, UtcTimestamp $now): ScopedRevocation;
}

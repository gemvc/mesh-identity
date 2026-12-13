<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Delegation;

use Gemvc\Mesh\Contracts\Delegation\DelegatorGrant;
use Gemvc\Mesh\Contracts\Delegation\GrantRevocationObservation;
use Gemvc\Mesh\Contracts\Delegation\GrantRevocationObservationKind;
use Gemvc\Mesh\Contracts\Delegation\GrantRevocationSource;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;

/**
 * Default grant-revocation knowledge: unsigned missing data is unavailable, not verified absence.
 */
final class UnavailableGrantRevocationSource implements GrantRevocationSource
{
    public function observe(DelegatorGrant $grant, UtcTimestamp $now): GrantRevocationObservation
    {
        return new GrantRevocationObservation(GrantRevocationObservationKind::Unavailable, $now, null, null);
    }
}

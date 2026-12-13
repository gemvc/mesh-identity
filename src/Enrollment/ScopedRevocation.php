<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Enrollment;

use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Security\RevocationObservation;

/**
 * A revocation observation the caller has already limited to one network.
 *
 * {@see RevocationObservation} has no network id. Enrollment and workload
 * authentication reject the observation when this network does not match
 * the membership, and they do not treat that mismatch as verified absence.
 */
final readonly class ScopedRevocation
{
    public function __construct(
        public NetworkId $networkId,
        public RevocationObservation $observation,
    ) {
    }
}

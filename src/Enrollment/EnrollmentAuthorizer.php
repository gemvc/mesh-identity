<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Enrollment;

use Gemvc\Mesh\Contracts\Identity\EnrollmentRequest;
use Gemvc\Mesh\Contracts\Identity\MembershipCredential;
use Gemvc\Mesh\Contracts\Node\NodeCapability;

/**
 * Operator decision for membership. This is not a published mesh contract.
 *
 * {@see grant()} is the only source of authorized capabilities.
 * The enrollment request has no capability list, and a renewal cannot supply a new one.
 */
interface EnrollmentAuthorizer
{
    /** @return list<NodeCapability> */
    public function grant(EnrollmentRequest $request): array;

    public function permitRenewal(MembershipCredential $current): void;
}

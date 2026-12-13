<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Tests\Support;

use Gemvc\Mesh\Contracts\Exception\MembershipRejected;
use Gemvc\Mesh\Contracts\Identity\EnrollmentRequest;
use Gemvc\Mesh\Contracts\Identity\MembershipCredential;
use Gemvc\Mesh\Contracts\Node\NodeCapability;
use Gemvc\Mesh\Identity\Enrollment\EnrollmentAuthorizer;

final class ConfigurableAuthorizer implements EnrollmentAuthorizer
{
    /** @var list<NodeCapability> */
    public array $grant = [NodeCapability::Business];

    public bool $allowEnroll = true;

    public bool $allowRenew = true;

    public function grant(EnrollmentRequest $request): array
    {
        if (!$this->allowEnroll) {
            throw new MembershipRejected('Enrollment is not authorized.');
        }

        return $this->grant;
    }

    public function permitRenewal(MembershipCredential $current): void
    {
        if (!$this->allowRenew) {
            throw new MembershipRejected('Renewal is not authorized.');
        }
    }
}


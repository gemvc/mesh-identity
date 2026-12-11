<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Membership;

use Gemvc\Mesh\Contracts\Identity\MembershipCredential;
use Gemvc\Mesh\Contracts\Security\MembershipState;

/**
 * The credential, including authorized capabilities, is present only when the state is Active.
 * Expired, revoked, untrusted, stale, and unavailable results do not expose capabilities.
 */
final readonly class MembershipAssessment
{
    public function __construct(
        public MembershipState $state,
        public ?MembershipCredential $credential,
    ) {
        if ($state === MembershipState::Active && !$credential instanceof MembershipCredential) {
            throw new \LogicException('An active membership includes its credential.');
        }
        if ($state !== MembershipState::Active && $credential instanceof MembershipCredential) {
            throw new \LogicException('Capabilities are available only for an active membership.');
        }
    }
}

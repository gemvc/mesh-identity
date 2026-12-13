<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Delegation;

use Gemvc\Mesh\Contracts\Delegation\DelegationVerificationContext;
use Gemvc\Mesh\Contracts\Delegation\DelegatorGrantVerifier;
use Gemvc\Mesh\Contracts\Delegation\UserDelegationVerifier;
use Gemvc\Mesh\Contracts\Delegation\VerifiedUserDelegation;
use Gemvc\Mesh\Contracts\Identity\TrustAnchor;
use Gemvc\Mesh\Contracts\Security\SignedDocument;
use Gemvc\Mesh\Contracts\Security\UnverifiedMaterial;
use Gemvc\Mesh\Contracts\Security\VerifiedWorkloadContext;

/**
 * Destination entry point: grant verification then statement verification. There is no workload-only fallback.
 */
final class Rs256DelegatedAuthentication
{
    public function __construct(
        private readonly DelegatorGrantVerifier $grants,
        private readonly UserDelegationVerifier $statements,
        private readonly TrustAnchor $issuer,
    ) {
    }

    public function verify(
        SignedDocument $grantDocument,
        UnverifiedMaterial $statement,
        VerifiedWorkloadContext $actor,
        DelegationVerificationContext $expected,
    ): VerifiedUserDelegation {
        $grant = $this->grants->verify($grantDocument, $this->issuer, $actor, $expected->now);

        return $this->statements->verify($statement, $grant, $actor, $expected);
    }
}

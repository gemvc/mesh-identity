<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Membership;

use Gemvc\Mesh\Contracts\Identity\TrustAnchor;
use Gemvc\Mesh\Contracts\Security\MembershipState;
use Gemvc\Mesh\Contracts\Security\RevocationObservation;
use Gemvc\Mesh\Contracts\Security\SignedDocument;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;
use Gemvc\Mesh\Identity\Jws\Rs256SignatureVerifier;
use Gemvc\Mesh\Identity\Trust\MembershipTrustPolicy;

/**
 * Verifies the detached RS256 signature, then reads capabilities only from that payload,
 * then applies {@see MembershipTrustPolicy}. Configuration is not an input.
 */
final class MembershipAssessor
{
    private Rs256SignatureVerifier $signatures;

    private MembershipTrustPolicy $policy;

    public function __construct()
    {
        $this->signatures = new Rs256SignatureVerifier();
        $this->policy = new MembershipTrustPolicy();
    }

    public function assess(
        SignedDocument $document,
        TrustAnchor $anchor,
        UtcTimestamp $now,
        RevocationObservation $revocation,
    ): MembershipAssessment {
        $this->signatures->verify($document, $anchor);
        $credential = CanonicalMembership::decode($document->payloadJson);
        $state = $this->policy->evaluate($credential, $anchor, $now, $revocation);
        if ($state !== MembershipState::Active) {
            return new MembershipAssessment($state, null);
        }

        return new MembershipAssessment($state, $credential);
    }
}

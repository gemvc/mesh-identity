<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Membership;

use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Identity\TrustAnchor;
use Gemvc\Mesh\Contracts\Security\MembershipState;
use Gemvc\Mesh\Contracts\Security\RevocationObservation;
use Gemvc\Mesh\Contracts\Security\SignedDocument;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;
use Gemvc\Mesh\Identity\Jws\Rs256SignatureVerifier;
use Gemvc\Mesh\Identity\Trust\MembershipTrustPolicy;

/**
 * Parses a membership without granting it, then checks a caller-supplied issuer key.
 *
 * The issuer anchor comes from trusted configuration. This class does not choose a key
 * from `issuer_key_id`, from the member `public_key_id`, or from the JWS `kid`.
 * A valid signature is not membership by itself. Capabilities are returned only for Active.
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
        TrustAnchor $trustedIssuer,
        NetworkId $expectedNetwork,
        UtcTimestamp $now,
        RevocationObservation $revocation,
    ): MembershipAssessment {
        $credential = CanonicalMembership::decode($document->payloadJson);
        $this->signatures->verify($document, $trustedIssuer);
        if (
            $document->signature->keyId->value !== $trustedIssuer->keyId->value
            || $credential->issuerKeyId->value !== $trustedIssuer->keyId->value
        ) {
            return new MembershipAssessment(MembershipState::Untrusted, null);
        }
        if ($credential->networkId->value !== $expectedNetwork->value) {
            return new MembershipAssessment(MembershipState::Untrusted, null);
        }
        $state = $this->policy->evaluate($credential, $trustedIssuer, $now, $revocation);
        if ($state !== MembershipState::Active) {
            return new MembershipAssessment($state, null);
        }

        return new MembershipAssessment($state, $credential);
    }
}

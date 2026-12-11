<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Trust;

use Gemvc\Mesh\Contracts\Identity\MembershipCredential;
use Gemvc\Mesh\Contracts\Identity\TrustAnchor;
use Gemvc\Mesh\Contracts\Security\MembershipState;
use Gemvc\Mesh\Contracts\Security\RevocationObservation;
use Gemvc\Mesh\Contracts\Security\RevocationObservationKind;
use Gemvc\Mesh\Contracts\Security\TrustPolicy;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;
use Gemvc\Mesh\Identity\Crypto\Rs256;

/**
 * Published TrustPolicy mapping. Signature bytes are not checked here.
 * A matching anchor has algorithm RS256 and the same key id as the credential's public key id.
 * Outside the validity window, including not-yet-valid, the published state is Expired.
 * Revocation kind is applied before the window, so an effective revocation stays Revoked after expiry.
 * Stale and unavailable observations are not Active.
 */
final class MembershipTrustPolicy implements TrustPolicy
{
    public function evaluate(
        MembershipCredential $credential,
        TrustAnchor $anchor,
        UtcTimestamp $now,
        RevocationObservation $revocation,
    ): MembershipState {
        if ($anchor->algorithm !== Rs256::NAME || $anchor->keyId->value !== $credential->publicKeyId->value) {
            return MembershipState::Untrusted;
        }

        return match ($revocation->kind) {
            RevocationObservationKind::Effective => MembershipState::Revoked,
            RevocationObservationKind::Stale => MembershipState::StaleRevocation,
            RevocationObservationKind::Unavailable => MembershipState::RevocationUnavailable,
            RevocationObservationKind::Absent => $credential->covers($now)
                ? MembershipState::Active
                : MembershipState::Expired,
        };
    }
}

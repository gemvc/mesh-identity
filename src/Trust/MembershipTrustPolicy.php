<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Trust;

use Gemvc\Mesh\Contracts\Identity\MembershipCredential;
use Gemvc\Mesh\Contracts\Identity\RevocationRecord;
use Gemvc\Mesh\Contracts\Identity\TrustAnchor;
use Gemvc\Mesh\Contracts\Security\MembershipState;
use Gemvc\Mesh\Contracts\Security\RevocationObservation;
use Gemvc\Mesh\Contracts\Security\RevocationObservationKind;
use Gemvc\Mesh\Contracts\Security\TrustPolicy;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;
use Gemvc\Mesh\Identity\Crypto\Rs256;

/**
 * Published TrustPolicy mapping. Signature bytes are not checked here.
 * A matching anchor is RS256 and the configured issuer key id, not the member public key id.
 * Outside the validity window, including not-yet-valid, the published state is Expired.
 * An applicable effective revocation is Revoked, including after expiry.
 * An unrelated effective record is UnrelatedRevocation.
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
        if ($anchor->algorithm !== Rs256::NAME || $anchor->keyId->value !== $credential->issuerKeyId->value) {
            return MembershipState::Untrusted;
        }
        if ($revocation->kind === RevocationObservationKind::Stale) {
            return MembershipState::StaleRevocation;
        }
        if ($revocation->kind === RevocationObservationKind::Unavailable) {
            return MembershipState::RevocationUnavailable;
        }
        if ($revocation->kind === RevocationObservationKind::Effective) {
            $record = $revocation->record;
            if (!$record instanceof RevocationRecord || !$record->appliesTo($credential)) {
                return MembershipState::UnrelatedRevocation;
            }

            return MembershipState::Revoked;
        }

        return $credential->covers($now) ? MembershipState::Active : MembershipState::Expired;
    }
}

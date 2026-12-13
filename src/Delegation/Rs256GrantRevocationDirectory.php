<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Delegation;

use Gemvc\Mesh\Contracts\Delegation\DelegatorGrant;
use Gemvc\Mesh\Contracts\Delegation\GrantRevocationObservation;
use Gemvc\Mesh\Contracts\Delegation\GrantRevocationObservationKind;
use Gemvc\Mesh\Contracts\Delegation\GrantRevocationSource;
use Gemvc\Mesh\Contracts\Exception\AuthenticationFailed;
use Gemvc\Mesh\Contracts\Exception\MembershipRejected;
use Gemvc\Mesh\Contracts\Identity\TrustAnchor;
use Gemvc\Mesh\Contracts\Security\SignedDocument;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;
use Gemvc\Mesh\Identity\Crypto\Rs256;
use Gemvc\Mesh\Identity\Jws\Rs256SignatureVerifier;

/**
 * Grant revocation from an issuer-signed snapshot. Unsigned missing data stays unavailable.
 *
 * A failed load does not clear accepted knowledge. An older `observed_at` cannot replace a newer set.
 * The same `observed_at` is accepted only for an identical payload. This directory is process-local:
 * a restart returns unavailable until the operator loads the latest signed set.
 *
 * This source does not read Mesh Sync membership revoke records.
 */
final class Rs256GrantRevocationDirectory implements GrantRevocationSource
{
    private ?CanonicalGrantRevocationSet $snapshot = null;

    public function __construct(private readonly TrustAnchor $issuer)
    {
        if ($this->issuer->algorithm !== Rs256::NAME) {
            throw new \InvalidArgumentException('Grant revocation directory requires an RS256 issuer.');
        }
    }

    public function load(SignedDocument $document): void
    {
        try {
            (new Rs256SignatureVerifier())->verify($document, $this->issuer);
        } catch (MembershipRejected | AuthenticationFailed) {
            throw new AuthenticationFailed('Grant revocation snapshot signature is not valid.');
        }
        if ($document->signature->keyId->value !== $this->issuer->keyId->value) {
            throw new AuthenticationFailed('Grant revocation snapshot signature is not valid.');
        }
        $incoming = CanonicalGrantRevocationSet::decode($document->payloadJson);
        if ($this->snapshot !== null) {
            if ($incoming->observedAt->isBefore($this->snapshot->observedAt)) {
                throw new AuthenticationFailed('Grant revocation snapshot would roll back accepted knowledge.');
            }
            if (
                !$incoming->observedAt->isAfter($this->snapshot->observedAt)
                && $incoming->encode() !== $this->snapshot->encode()
            ) {
                throw new AuthenticationFailed('Grant revocation snapshot conflicts with accepted knowledge.');
            }
        }
        $this->snapshot = $incoming;
    }

    public function observe(DelegatorGrant $grant, UtcTimestamp $now): GrantRevocationObservation
    {
        if ($this->snapshot === null) {
            return new GrantRevocationObservation(GrantRevocationObservationKind::Unavailable, $now, null, null);
        }
        if ($this->snapshot->networkId->value !== $grant->networkId->value) {
            return new GrantRevocationObservation(GrantRevocationObservationKind::Unverified, $now, null, null);
        }
        if (!$this->snapshot->freshUntil->isAfter($now)) {
            return new GrantRevocationObservation(
                GrantRevocationObservationKind::Stale,
                $now,
                $this->snapshot->freshUntil,
                null,
            );
        }
        foreach ($this->snapshot->revokes as $revoke) {
            if ($revoke->appliesTo($grant) && !$now->isBefore($revoke->effectiveAt)) {
                return new GrantRevocationObservation(
                    GrantRevocationObservationKind::Effective,
                    $now,
                    $this->snapshot->freshUntil,
                    $revoke,
                );
            }
        }

        return new GrantRevocationObservation(
            GrantRevocationObservationKind::Absent,
            $now,
            $this->snapshot->freshUntil,
            null,
        );
    }
}

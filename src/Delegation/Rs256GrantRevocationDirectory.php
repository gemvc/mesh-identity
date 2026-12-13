<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Delegation;

use Gemvc\Mesh\Contracts\Delegation\DelegatorGrant;
use Gemvc\Mesh\Contracts\Delegation\DelegatorGrantRevoke;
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
 * Grant revocation from an issuer-signed snapshot plus irreversible local tombstones.
 *
 * Unsigned missing data stays unavailable. A failed load does not clear accepted knowledge.
 * An older `observed_at` cannot replace a newer set. The same `observed_at` is accepted only
 * for an identical payload. Revoked grant identifiers stay denied for the lifetime of that
 * grant id even when a later signed snapshot omits them. Reinstatement requires a new grant id.
 *
 * With {@see GrantRevocationCheckpoint}, this directory is restart-safe. Without a checkpoint,
 * restart returns unavailable until a signed set is loaded. Missing or empty checkpoint files
 * are unavailable (fail closed). Deleting the checkpoint is a destructive reset.
 *
 * This source does not read Mesh Sync membership revoke records.
 */
final class Rs256GrantRevocationDirectory implements GrantRevocationSource
{
    private ?CanonicalGrantRevocationSet $snapshot = null;

    /** @var list<DelegatorGrantRevoke> */
    private array $tombstones = [];

    private ?UtcTimestamp $highWaterObservedAt = null;

    public function __construct(
        private readonly TrustAnchor $issuer,
        private readonly ?GrantRevocationCheckpoint $checkpoint = null,
    ) {
        if ($this->issuer->algorithm !== Rs256::NAME) {
            throw new \InvalidArgumentException('Grant revocation directory requires an RS256 issuer.');
        }
        if ($this->checkpoint !== null) {
            $restored = $this->checkpoint->restore($this->issuer);
            if ($restored !== null) {
                $this->snapshot = $restored->freshness;
                $this->tombstones = $restored->tombstones;
                $this->highWaterObservedAt = $restored->highWaterObservedAt;
            }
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
        $highWater = $this->highWaterObservedAt ?? $this->snapshot?->observedAt;
        if ($highWater !== null) {
            if ($incoming->observedAt->isBefore($highWater)) {
                throw new AuthenticationFailed('Grant revocation snapshot would roll back accepted knowledge.');
            }
            if (
                !$incoming->observedAt->isAfter($highWater)
                && ($this->snapshot === null || $incoming->encode() !== $this->snapshot->encode())
            ) {
                throw new AuthenticationFailed('Grant revocation snapshot conflicts with accepted knowledge.');
            }
        }
        $this->snapshot = $incoming;
        $this->tombstones = self::unionTombstones($this->tombstones, $incoming->revokes);
        $this->highWaterObservedAt = $incoming->observedAt;
        if ($this->checkpoint !== null) {
            $this->checkpoint->persist($document, $incoming, $this->tombstones, $incoming->observedAt);
        }
    }

    public function observe(DelegatorGrant $grant, UtcTimestamp $now): GrantRevocationObservation
    {
        if ($this->snapshot === null) {
            return new GrantRevocationObservation(GrantRevocationObservationKind::Unavailable, $now, null, null);
        }
        foreach ($this->tombstones as $revoke) {
            if ($revoke->appliesTo($grant) && !$now->isBefore($revoke->effectiveAt)) {
                return new GrantRevocationObservation(
                    GrantRevocationObservationKind::Effective,
                    $now,
                    $this->snapshot->freshUntil,
                    $revoke,
                );
            }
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

        return new GrantRevocationObservation(
            GrantRevocationObservationKind::Absent,
            $now,
            $this->snapshot->freshUntil,
            null,
        );
    }

    /**
     * @param list<DelegatorGrantRevoke> $existing
     * @param list<DelegatorGrantRevoke> $incoming
     * @return list<DelegatorGrantRevoke>
     */
    private static function unionTombstones(array $existing, array $incoming): array
    {
        $index = [];
        foreach (array_merge($existing, $incoming) as $revoke) {
            $key = $revoke->grantId->value . "\0" . $revoke->subjectCredentialId->value;
            $current = $index[$key] ?? null;
            if ($current === null || $revoke->effectiveAt->isBefore($current->effectiveAt)) {
                $index[$key] = $revoke;
            }
        }

        return array_values($index);
    }
}

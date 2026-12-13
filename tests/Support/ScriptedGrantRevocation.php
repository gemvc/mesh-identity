<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Tests\Support;

use Gemvc\Mesh\Contracts\Delegation\DelegatorGrant;
use Gemvc\Mesh\Contracts\Delegation\DelegatorGrantRevoke;
use Gemvc\Mesh\Contracts\Delegation\GrantRevocationObservation;
use Gemvc\Mesh\Contracts\Delegation\GrantRevocationObservationKind;
use Gemvc\Mesh\Contracts\Delegation\GrantRevocationSource;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;

final class ScriptedGrantRevocation implements GrantRevocationSource
{
    public GrantRevocationObservationKind $kind = GrantRevocationObservationKind::Absent;

    public ?DelegatorGrantRevoke $record = null;

    public function observe(DelegatorGrant $grant, UtcTimestamp $now): GrantRevocationObservation
    {
        $fresh = UtcTimestamp::parse(
            $now->instant->setTimestamp($now->instant->getTimestamp() + 60)->format('Y-m-d\TH:i:s\Z')
        );
        if ($this->kind === GrantRevocationObservationKind::Absent) {
            return new GrantRevocationObservation($this->kind, $now, $fresh, null);
        }
        if ($this->kind === GrantRevocationObservationKind::Effective) {
            $record = $this->record ?? new DelegatorGrantRevoke(
                'dgr-1',
                $grant->grantId,
                $grant->subjectCredentialId,
                $now,
            );

            return new GrantRevocationObservation($this->kind, $now, $fresh, $record);
        }
        if ($this->kind === GrantRevocationObservationKind::Stale) {
            return new GrantRevocationObservation($this->kind, $now, $now, null);
        }

        return new GrantRevocationObservation($this->kind, $now, null, null);
    }
}

<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Enrollment;

use Gemvc\Mesh\Contracts\Exception\MembershipRejected;
use Gemvc\Mesh\Contracts\Exception\ReplayRejectedException;
use Gemvc\Mesh\Contracts\Identity\CredentialId;
use Gemvc\Mesh\Contracts\Identity\InstanceId;
use Gemvc\Mesh\Contracts\Identity\KeyId;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Identity\ServiceId;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;

/**
 * Issues and consumes enrollment challenges.
 *
 * {@see Rs256Enrollment} depends on this interface, not on a particular store.
 * A replacement can persist challenges without changing enrollment.
 */
interface ChallengeStore
{
    public function issue(
        string $purpose,
        NetworkId $networkId,
        ServiceId $serviceId,
        InstanceId $instanceId,
        KeyId $memberKeyId,
        UtcTimestamp $now,
        ?CredentialId $credentialId,
    ): string;

    /**
     * @throws MembershipRejected when the challenge is unknown, mismatched, or expired
     * @throws ReplayRejectedException when the challenge was already consumed
     */
    public function consume(
        string $token,
        string $purpose,
        NetworkId $networkId,
        ServiceId $serviceId,
        InstanceId $instanceId,
        KeyId $memberKeyId,
        UtcTimestamp $now,
        ?CredentialId $credentialId,
    ): void;
}

<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Enrollment;

use Gemvc\Mesh\Contracts\Identity\InstanceId;
use Gemvc\Mesh\Contracts\Identity\KeyId;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Identity\ServiceId;

/** One issued challenge held by an in-memory store. Not a wire document. */
final readonly class PendingChallenge
{
    public function __construct(
        public string $purpose,
        public NetworkId $networkId,
        public ServiceId $serviceId,
        public InstanceId $instanceId,
        public KeyId $memberKeyId,
        public int $expiresAt,
        public string $binding,
        public string $credentialId,
    ) {
    }
}

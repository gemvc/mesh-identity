<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Enrollment;

use Gemvc\Mesh\Contracts\Identity\CredentialId;
use Gemvc\Mesh\Contracts\Identity\MembershipCredential;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Security\SignedDocument;

/**
 * Trusted record of memberships this authority has signed.
 *
 * Renewal and workload authentication resolve the member key from this directory.
 * They do not accept a public key supplied with the later request.
 * A replacement store does not require a change to enrollment.
 * This is not a network registry and it is not shared across processes by itself.
 */
interface MembershipDirectory
{
    public function find(NetworkId $network, CredentialId $id): ?StoredMembership;

    public function findByCredential(CredentialId $id): ?StoredMembership;

    public function save(MembershipCredential $credential, SignedDocument $document, string $publicPem): void;
}

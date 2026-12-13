<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Enrollment;

use Gemvc\Mesh\Contracts\Identity\MembershipCredential;
use Gemvc\Mesh\Contracts\Security\SignedDocument;

/** An issuer-signed membership and the member public key checked at enrollment. */
final readonly class StoredMembership
{
    public function __construct(
        public MembershipCredential $credential,
        public SignedDocument $document,
        public string $publicPem,
    ) {
    }
}

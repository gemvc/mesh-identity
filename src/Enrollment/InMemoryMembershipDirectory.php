<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Enrollment;

use Gemvc\Mesh\Contracts\Exception\MembershipRejected;
use Gemvc\Mesh\Contracts\Identity\CredentialId;
use Gemvc\Mesh\Contracts\Identity\MembershipCredential;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Identity\TrustAnchor;
use Gemvc\Mesh\Contracts\Security\SignedDocument;
use Gemvc\Mesh\Identity\Crypto\RsaPublicKey;
use Gemvc\Mesh\Identity\Crypto\Rs256;
use Gemvc\Mesh\Identity\Jws\Rs256SignatureVerifier;
use Gemvc\Mesh\Identity\Membership\CanonicalMembership;

/**
 * Process-local membership directory.
 *
 * Saving checks the issuer signature and the member-key fingerprint.
 * A caller-supplied public key is stored only when that fingerprint is the
 * credential's member key id and the configured issuer signed the payload.
 * Another process does not see these records.
 */
final class InMemoryMembershipDirectory implements MembershipDirectory
{
    /** @var array<string, StoredMembership> */
    private array $byCredential = [];

    /** @var array<string, StoredMembership> */
    private array $byNetwork = [];

    public function __construct(private readonly TrustAnchor $issuer)
    {
        if ($this->issuer->algorithm !== Rs256::NAME) {
            throw new \InvalidArgumentException('Membership directory requires an RS256 issuer.');
        }
    }

    public function find(NetworkId $network, CredentialId $id): ?StoredMembership
    {
        return $this->byNetwork[$network->value . "\0" . $id->value] ?? null;
    }

    public function findByCredential(CredentialId $id): ?StoredMembership
    {
        return $this->byCredential[$id->value] ?? null;
    }

    public function save(MembershipCredential $credential, SignedDocument $document, string $publicPem): void
    {
        if (isset($this->byCredential[$credential->credentialId->value])) {
            throw new MembershipRejected('Membership credential id is already issued.');
        }
        if (preg_match('/PRIVATE[ ]KEY/i', $document->payloadJson) === 1 || preg_match('/PRIVATE[ ]KEY/i', $publicPem) === 1) {
            throw new MembershipRejected('Membership payload must not contain a private key.');
        }
        $memberKey = RsaPublicKey::fromPem($publicPem);
        if (MemberKeyId::fromPublicKey($memberKey)->value !== $credential->publicKeyId->value) {
            throw new MembershipRejected('Member key id is not the fingerprint of the stored public key.');
        }
        if ($credential->issuerKeyId->value !== $this->issuer->keyId->value) {
            throw new MembershipRejected('Stored membership issuer does not match the configured issuer.');
        }
        if (CanonicalMembership::encode($credential) !== $document->payloadJson) {
            throw new MembershipRejected('Signed payload does not match the membership credential.');
        }
        (new Rs256SignatureVerifier())->verify($document, $this->issuer);
        $stored = new StoredMembership($credential, $document, $memberKey->pem());
        $this->byCredential[$credential->credentialId->value] = $stored;
        $this->byNetwork[$credential->networkId->value . "\0" . $credential->credentialId->value] = $stored;
    }
}

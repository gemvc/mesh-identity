<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Delegation;

use Gemvc\Mesh\Contracts\Delegation\DelegatorGrant;
use Gemvc\Mesh\Contracts\Delegation\DelegatorGrantRevoke;
use Gemvc\Mesh\Contracts\Exception\AuthenticationFailed;
use Gemvc\Mesh\Contracts\Identity\TrustAnchor;
use Gemvc\Mesh\Contracts\Security\SignedDocument;
use Gemvc\Mesh\Identity\Crypto\RsaPrivateKey;
use Gemvc\Mesh\Identity\Crypto\Rs256;
use Gemvc\Mesh\Identity\Jws\Rs256Signer;

/**
 * Signs delegator grants and grant-revocation snapshots with the configured membership issuer key.
 *
 * Local configuration does not create a trusted grant. Only this signature does.
 */
final class Rs256DelegatorGrantAuthority
{
    private Rs256Signer $signer;

    public function __construct(
        RsaPrivateKey $issuerKey,
        private readonly TrustAnchor $issuer,
    ) {
        if ($this->issuer->algorithm !== Rs256::NAME) {
            throw new \InvalidArgumentException('Delegator grant authority requires an RS256 issuer.');
        }
        $this->signer = new Rs256Signer($this->issuer->keyId, $issuerKey);
    }

    public function signGrant(DelegatorGrant $grant): SignedDocument
    {
        if ($grant->issuerKeyId->value !== $this->issuer->keyId->value) {
            throw new AuthenticationFailed('Grant issuer key id does not match the configured authority.');
        }

        return new SignedDocument($grant->canonicalJson(), $this->signer->sign($grant->canonicalJson(), $this->issuer->keyId), 1);
    }

    public function signRevoke(DelegatorGrantRevoke $revoke): SignedDocument
    {
        return new SignedDocument($revoke->canonicalJson(), $this->signer->sign($revoke->canonicalJson(), $this->issuer->keyId), 1);
    }

    public function signRevocationSet(CanonicalGrantRevocationSet $set): SignedDocument
    {
        $payload = $set->encode();

        return new SignedDocument($payload, $this->signer->sign($payload, $this->issuer->keyId), 1);
    }
}

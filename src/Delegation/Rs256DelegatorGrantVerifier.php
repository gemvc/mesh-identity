<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Delegation;

use Gemvc\Mesh\Contracts\Delegation\DelegatorGrant;
use Gemvc\Mesh\Contracts\Delegation\DelegatorGrantVerifier;
use Gemvc\Mesh\Contracts\Delegation\GrantRevocationObservationKind;
use Gemvc\Mesh\Contracts\Delegation\GrantRevocationSource;
use Gemvc\Mesh\Contracts\Exception\AuthenticationFailed;
use Gemvc\Mesh\Contracts\Exception\MembershipRejected;
use Gemvc\Mesh\Contracts\Identity\TrustAnchor;
use Gemvc\Mesh\Contracts\Security\MembershipState;
use Gemvc\Mesh\Contracts\Security\SignedDocument;
use Gemvc\Mesh\Contracts\Security\VerifiedWorkloadContext;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;
use Gemvc\Mesh\Identity\Crypto\Rs256;
use Gemvc\Mesh\Identity\Enrollment\MembershipDirectory;
use Gemvc\Mesh\Identity\Enrollment\NetworkRevocationSource;
use Gemvc\Mesh\Identity\Jws\Rs256SignatureVerifier;
use Gemvc\Mesh\Identity\Membership\MembershipAssessor;

/**
 * Verifies an issuer-signed delegator grant. A member signature is not grant authority.
 */
final class Rs256DelegatorGrantVerifier implements DelegatorGrantVerifier
{
    public function __construct(
        private readonly MembershipDirectory $memberships,
        private readonly NetworkRevocationSource $membershipRevocations,
        private readonly GrantRevocationSource $grantRevocations,
        private readonly TrustAnchor $issuer,
    ) {
        if ($this->issuer->algorithm !== Rs256::NAME) {
            throw new \InvalidArgumentException('Delegator grant verifier requires an RS256 issuer.');
        }
    }

    public function verify(
        SignedDocument $presented,
        TrustAnchor $issuer,
        VerifiedWorkloadContext $actor,
        UtcTimestamp $now,
    ): DelegatorGrant {
        if ($issuer->keyId->value !== $this->issuer->keyId->value || $issuer->algorithm !== Rs256::NAME) {
            throw new AuthenticationFailed('Delegator grant issuer is not the configured authority.');
        }
        $grant = CanonicalDelegatorGrant::decode($presented->payloadJson);
        try {
            (new Rs256SignatureVerifier())->verify($presented, $issuer);
        } catch (MembershipRejected) {
            throw new AuthenticationFailed('Delegator grant signature is not valid.');
        }
        if (
            $presented->signature->keyId->value !== $issuer->keyId->value
            || $grant->issuerKeyId->value !== $issuer->keyId->value
        ) {
            throw new AuthenticationFailed('Delegator grant issuer is not the configured authority.');
        }
        if ($grant->networkId->value !== $actor->networkId->value) {
            throw new AuthenticationFailed('Delegator grant network does not match.');
        }
        if (
            $grant->subjectCredentialId->value !== $actor->credentialId->value
            || $grant->subjectServiceId->value !== $actor->serviceId->value
            || $grant->subjectInstanceId->value !== $actor->instanceId->value
        ) {
            throw new AuthenticationFailed('Delegator grant subject does not match the acting workload.');
        }
        $stored = $this->memberships->find($grant->networkId, $grant->subjectCredentialId);
        if ($stored === null) {
            throw new AuthenticationFailed('Delegator grant membership is not trusted.');
        }
        if ($stored->credential->publicKeyId->value !== $grant->subjectPublicKeyId->value) {
            throw new AuthenticationFailed('Delegator grant member key does not match the stored membership.');
        }
        if (
            $stored->credential->serviceId->value !== $grant->subjectServiceId->value
            || $stored->credential->instanceId->value !== $grant->subjectInstanceId->value
        ) {
            throw new AuthenticationFailed('Delegator grant membership identity does not match.');
        }
        $scoped = $this->membershipRevocations->observe($stored->credential, $now);
        if ($scoped->networkId->value !== $stored->credential->networkId->value) {
            throw new AuthenticationFailed('Membership revocation information is not scoped to this network.');
        }
        $assessment = (new MembershipAssessor())->assess(
            $stored->document,
            $issuer,
            $grant->networkId,
            $now,
            $scoped->observation,
        );
        if ($assessment->state !== MembershipState::Active) {
            throw new AuthenticationFailed('Delegator grant membership is not active.');
        }
        if (!$grant->covers($now)) {
            throw new AuthenticationFailed('Delegator grant is not within its validity period.');
        }
        $grantRevocation = $this->grantRevocations->observe($grant, $now);
        if ($grantRevocation->kind !== GrantRevocationObservationKind::Absent) {
            throw new AuthenticationFailed('Delegator grant revocation observation is not verified absence.');
        }

        return $grant;
    }
}

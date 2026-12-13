<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Delegation;

use Gemvc\Mesh\Contracts\Delegation\DelegationVerificationContext;
use Gemvc\Mesh\Contracts\Delegation\DelegatorGrant;
use Gemvc\Mesh\Contracts\Delegation\UserDelegationStatement;
use Gemvc\Mesh\Contracts\Delegation\UserDelegationVerifier;
use Gemvc\Mesh\Contracts\Delegation\VerifiedUserDelegation;
use Gemvc\Mesh\Contracts\Exception\AuthenticationFailed;
use Gemvc\Mesh\Contracts\Exception\MembershipRejected;
use Gemvc\Mesh\Contracts\Exception\ReplayRejectedException;
use Gemvc\Mesh\Contracts\Security\DelegatedUserContext;
use Gemvc\Mesh\Contracts\Security\ReplayGuard;
use Gemvc\Mesh\Contracts\Security\UnverifiedMaterial;
use Gemvc\Mesh\Contracts\Security\VerifiedWorkloadContext;
use Gemvc\Mesh\Identity\Crypto\Base64Url;
use Gemvc\Mesh\Identity\Crypto\RsaPublicKey;
use Gemvc\Mesh\Identity\Crypto\Rs256;
use Gemvc\Mesh\Identity\Enrollment\MembershipDirectory;

/**
 * Independently verifies a compact user-delegation statement against an already verified grant and workload.
 *
 * Matching payload digests are not acceptance. The member RS256 signature must verify.
 * This class does not accept raw user headers or unverified DTOs.
 */
final class Rs256UserDelegationVerifier implements UserDelegationVerifier
{
    public function __construct(
        private readonly MembershipDirectory $memberships,
        private readonly ReplayGuard $replays,
    ) {
    }

    public function verify(
        UnverifiedMaterial $presented,
        DelegatorGrant $grant,
        VerifiedWorkloadContext $actor,
        DelegationVerificationContext $expected,
    ): VerifiedUserDelegation {
        if ($presented->scheme !== UserDelegationStatement::SCHEME) {
            throw new AuthenticationFailed('User delegation scheme is not accepted.');
        }
        $parts = explode('.', $presented->material);
        if (count($parts) !== 3 || $parts[0] === '' || $parts[1] === '' || $parts[2] === '') {
            throw new AuthenticationFailed('User delegation statement is not a compact RS256 JWS.');
        }
        try {
            $header = $this->object(Base64Url::decode($parts[0]));
            $payloadJson = Base64Url::decode($parts[1]);
            $rawSignature = Base64Url::decode($parts[2]);
        } catch (\InvalidArgumentException) {
            throw new AuthenticationFailed('User delegation statement is not a compact RS256 JWS.');
        }
        $headerNames = array_keys($header);
        sort($headerNames);
        $algorithm = $header['alg'] ?? null;
        $keyId = $header['kid'] ?? null;
        if ($headerNames !== ['alg', 'kid'] || $algorithm !== Rs256::NAME || !is_string($keyId)) {
            throw new AuthenticationFailed('User delegation algorithm or key id is not accepted.');
        }
        if ($keyId !== $grant->subjectPublicKeyId->value) {
            throw new AuthenticationFailed('User delegation signer is not the grant subject key.');
        }
        $claims = CanonicalUserDelegation::decode($payloadJson);
        $stored = $this->memberships->find($grant->networkId, $grant->subjectCredentialId);
        if ($stored === null || $stored->credential->publicKeyId->value !== $grant->subjectPublicKeyId->value) {
            throw new AuthenticationFailed('User delegation membership is not trusted.');
        }
        if ($stored->credential->publicKeyId->value !== $keyId) {
            throw new AuthenticationFailed('User delegation signer is not the stored member key.');
        }
        try {
            RsaPublicKey::fromPem($stored->publicPem)->verifySha256($parts[0] . '.' . $parts[1], $rawSignature);
        } catch (MembershipRejected) {
            throw new AuthenticationFailed('User delegation signature is not valid.');
        }
        if (!$claims->fitsGrant($grant) || !$claims->matchesActor($actor)) {
            throw new AuthenticationFailed('User delegation does not fit the grant or acting workload.');
        }
        if ($claims->actorCredentialId->value !== $stored->credential->credentialId->value) {
            throw new AuthenticationFailed('User delegation membership credential does not match.');
        }
        if ($claims->networkId->value !== $expected->expectedNetwork->value) {
            throw new AuthenticationFailed('User delegation network does not match.');
        }
        if ($claims->destinationServiceId->value !== $expected->expectedDestination->value) {
            throw new AuthenticationFailed('User delegation destination does not match.');
        }
        if (
            $claims->apiService !== $expected->expectedApiService
            || $claims->apiMethod !== $expected->expectedApiMethod
        ) {
            throw new AuthenticationFailed('User delegation operation does not match.');
        }
        if (!hash_equals($expected->requestBinding, $claims->requestBinding)) {
            throw new AuthenticationFailed('User delegation base request binding does not match.');
        }
        $now = $expected->now->instant->getTimestamp();
        if ($claims->issuedAt > $now) {
            throw new AuthenticationFailed('User delegation is not yet valid.');
        }
        if ($claims->expiresAt <= $now || $claims->issuedAt >= $claims->expiresAt) {
            throw new AuthenticationFailed('User delegation has expired.');
        }
        if ($claims->expiresAt - $claims->issuedAt > DelegatorGrant::ABSOLUTE_MAX_TTL_SECONDS) {
            throw new AuthenticationFailed('User delegation lifetime exceeds the maximum.');
        }
        if ($claims->hopLimit !== DelegatorGrant::REQUIRED_MAX_HOP_LIMIT) {
            throw new AuthenticationFailed('User delegation hop limit is not accepted.');
        }
        try {
            $this->replays->accept(
                DelegationReplay::id($claims->networkId->value, $claims->actorCredentialId->value, $claims->tokenId),
                $expected->now,
            );
        } catch (ReplayRejectedException $exception) {
            throw new AuthenticationFailed('User delegation statement was already accepted.', 0, $exception);
        }

        return new VerifiedUserDelegation(
            new DelegatedUserContext($claims->userContext(), $actor),
            $claims->grantId,
            $claims->scope,
            $claims->tenant,
            $claims->expiresAt,
            $claims->tokenId,
            $claims->sourceUserExpiresAt,
        );
    }

    /** @return array<mixed> */
    private function object(string $json): array
    {
        try {
            $decoded = json_decode($json, true, 8, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw new \InvalidArgumentException('User delegation JSON is invalid.');
        }
        if (!is_array($decoded) || array_is_list($decoded)) {
            throw new \InvalidArgumentException('User delegation JSON is invalid.');
        }

        return $decoded;
    }
}

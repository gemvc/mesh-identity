<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Delegation;

use Gemvc\Mesh\Contracts\Delegation\DelegationAuthorityPolicy;
use Gemvc\Mesh\Contracts\Delegation\DelegatorGrant;
use Gemvc\Mesh\Contracts\Delegation\RolePermissionMap;
use Gemvc\Mesh\Contracts\Delegation\UserDelegationClaims;
use Gemvc\Mesh\Contracts\Delegation\UserDelegationIssuer;
use Gemvc\Mesh\Contracts\Delegation\UserDelegationStatement;
use Gemvc\Mesh\Contracts\Exception\AuthenticationFailed;
use Gemvc\Mesh\Contracts\Exception\AuthorizationDenied;
use Gemvc\Mesh\Contracts\Exception\InvalidContractException;
use Gemvc\Mesh\Contracts\Identity\ServiceId;
use Gemvc\Mesh\Contracts\Security\UnverifiedMaterial;
use Gemvc\Mesh\Contracts\Security\VerifiedUserContext;
use Gemvc\Mesh\Contracts\Security\VerifiedWorkloadContext;
use Gemvc\Mesh\Identity\Clock\InstantClock;
use Gemvc\Mesh\Identity\Crypto\Base64Url;
use Gemvc\Mesh\Identity\Crypto\RsaPrivateKey;
use Gemvc\Mesh\Identity\Crypto\Rs256;
use Gemvc\Mesh\Identity\Enrollment\MemberKeyId;
use Gemvc\Mesh\Identity\Enrollment\MembershipDirectory;

/**
 * Mints a compact user-delegation statement. It never copies a user bearer token.
 */
final class Rs256UserDelegationIssuer implements UserDelegationIssuer
{
    public function __construct(
        private readonly RsaPrivateKey $actorKey,
        private readonly string $actorPublicPem,
        private readonly MembershipDirectory $memberships,
        private readonly InstantClock $clock,
        private readonly DelegationAuthorityPolicy $policy,
    ) {
    }

    /**
     * @param list<string> $requestedPermissions
     */
    public function issue(
        DelegatorGrant $grant,
        VerifiedUserContext $user,
        VerifiedWorkloadContext $actor,
        RolePermissionMap $rolePermissions,
        string $destinationServiceId,
        string $apiService,
        string $apiMethod,
        string $requestBinding,
        int $ttlSeconds,
        int $sourceUserExpiresAt,
        ?string $tenant,
        array $requestedPermissions,
    ): UnverifiedMaterial {
        if ($sourceUserExpiresAt < 1) {
            throw new AuthenticationFailed('Source user authorization expiry cannot be established.');
        }
        $actorKeyId = MemberKeyId::fromPublicPem($this->actorPublicPem);
        if ($actorKeyId->value !== $grant->subjectPublicKeyId->value) {
            throw new AuthorizationDenied('Delegation signer is not the grant subject key.');
        }
        if (
            $actor->networkId->value !== $grant->networkId->value
            || $actor->credentialId->value !== $grant->subjectCredentialId->value
            || $actor->serviceId->value !== $grant->subjectServiceId->value
            || $actor->instanceId->value !== $grant->subjectInstanceId->value
        ) {
            throw new AuthorizationDenied('Acting workload is not the grant subject.');
        }
        $stored = $this->memberships->find($grant->networkId, $grant->subjectCredentialId);
        if ($stored === null || $stored->credential->publicKeyId->value !== $grant->subjectPublicKeyId->value) {
            throw new AuthorizationDenied('Delegator membership is not the grant subject.');
        }
        if (!$grant->trustsUserIssuer($user->issuer)) {
            throw new AuthorizationDenied('User issuer is not trusted by the grant.');
        }
        try {
            $destination = new ServiceId($destinationServiceId);
        } catch (InvalidContractException $exception) {
            throw new AuthorizationDenied('Delegation destination is not authorized.', 0, $exception);
        }
        if (!$grant->authorizesDestination($destination) || !$grant->authorizesOperation($apiService, $apiMethod)) {
            throw new AuthorizationDenied('Delegation destination or operation is not authorized.');
        }
        $mapped = $rolePermissions->intersectWithUser($user, $requestedPermissions);
        if ($mapped === [] || !$grant->authorizesScope($mapped)) {
            throw new AuthorizationDenied('Requested permissions are not authorized.');
        }
        if (!$grant->tenant->accepts($tenant)) {
            throw new AuthorizationDenied('Delegation tenant is not authorized.');
        }
        $now = $this->clock->now();
        if (!$grant->covers($now) || !$stored->credential->covers($now)) {
            throw new AuthorizationDenied('Grant or membership is not valid at issuance time.');
        }
        $issuedAt = $now->instant->getTimestamp();
        if ($ttlSeconds < 1 || $ttlSeconds > $this->policy->absoluteMaxTtlSeconds) {
            throw new AuthorizationDenied('Delegation lifetime is outside the configured maximum.');
        }
        if ($ttlSeconds > $grant->maxTtlSeconds) {
            throw new AuthorizationDenied('Delegation lifetime exceeds the grant maximum.');
        }
        $grantRemaining = $grant->notAfter->instant->getTimestamp() - $issuedAt;
        $membershipRemaining = $stored->credential->notAfter->instant->getTimestamp() - $issuedAt;
        $userRemaining = $sourceUserExpiresAt - $issuedAt;
        $ttl = min($ttlSeconds, $this->policy->defaultTtlSeconds, $grantRemaining, $membershipRemaining, $userRemaining);
        if ($ttl < 1) {
            throw new AuthorizationDenied('Delegation lifetime cannot be established within remaining validity.');
        }
        $expiresAt = $issuedAt + $ttl;
        try {
            $claims = new UserDelegationClaims(
                $grant->grantId,
                $grant->networkId,
                $grant->subjectCredentialId,
                $grant->subjectServiceId,
                $grant->subjectInstanceId,
                $user->userId,
                $user->issuer,
                $user->audience,
                $user->roles,
                $destination,
                $apiService,
                $apiMethod,
                $mapped,
                $tenant,
                $issuedAt,
                $expiresAt,
                bin2hex(random_bytes(16)),
                $requestBinding,
                DelegatorGrant::REQUIRED_MAX_HOP_LIMIT,
                $sourceUserExpiresAt,
            );
        } catch (InvalidContractException $exception) {
            throw new AuthorizationDenied('Delegation statement is not authorized.', 0, $exception);
        }
        if (!$claims->fitsGrant($grant) || !$claims->matchesActor($actor)) {
            throw new AuthorizationDenied('Delegation statement does not fit the grant.');
        }
        $payloadJson = $claims->canonicalJson();
        $headerJson = json_encode(
            ['alg' => Rs256::NAME, 'kid' => $grant->subjectPublicKeyId->value],
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES
        );
        $header = Base64Url::encode($headerJson);
        $payload = Base64Url::encode($payloadJson);
        $signingInput = $header . '.' . $payload;

        return new UnverifiedMaterial(
            UserDelegationStatement::SCHEME,
            $signingInput . '.' . Base64Url::encode($this->actorKey->signSha256($signingInput)),
        );
    }
}

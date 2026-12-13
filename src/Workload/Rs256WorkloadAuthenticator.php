<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Workload;

use Gemvc\Mesh\Contracts\Exception\AuthenticationFailed;
use Gemvc\Mesh\Contracts\Exception\InvalidContractException;
use Gemvc\Mesh\Contracts\Exception\MembershipRejected;
use Gemvc\Mesh\Contracts\Exception\ReplayRejectedException;
use Gemvc\Mesh\Contracts\Identity\CredentialId;
use Gemvc\Mesh\Contracts\Identity\TrustAnchor;
use Gemvc\Mesh\Contracts\Security\MembershipState;
use Gemvc\Mesh\Contracts\Security\ReplayGuard;
use Gemvc\Mesh\Contracts\Security\UnverifiedMaterial;
use Gemvc\Mesh\Contracts\Security\VerifiedWorkloadContext;
use Gemvc\Mesh\Contracts\Security\WorkloadAuthenticationContext;
use Gemvc\Mesh\Contracts\Security\WorkloadAuthenticator;
use Gemvc\Mesh\Identity\Crypto\Base64Url;
use Gemvc\Mesh\Identity\Crypto\RsaPublicKey;
use Gemvc\Mesh\Identity\Crypto\Rs256;
use Gemvc\Mesh\Identity\Enrollment\MembershipDirectory;
use Gemvc\Mesh\Identity\Enrollment\NetworkRevocationSource;
use Gemvc\Mesh\Identity\Membership\MembershipAssessor;

/**
 * Verifies a compact RS256 workload proof against a trusted membership.
 *
 * The member public key comes from the directory filled at enrollment.
 * The expected algorithm is RS256 in this class. The header cannot select another one.
 * A membership credential alone is not authentication. The proof must be signed by that member key.
 * HTTP headers are not an argument of this method. End-user authentication is a different contract.
 */
final class Rs256WorkloadAuthenticator implements WorkloadAuthenticator
{
    public function __construct(
        private readonly MembershipDirectory $memberships,
        private readonly TrustAnchor $issuer,
        private readonly NetworkRevocationSource $revocations,
        private readonly ReplayGuard $replays,
    ) {
        if ($this->issuer->algorithm !== Rs256::NAME) {
            throw new \InvalidArgumentException('Workload authenticator requires an RS256 issuer.');
        }
    }

    public function authenticate(
        UnverifiedMaterial $presented,
        WorkloadAuthenticationContext $expected,
    ): VerifiedWorkloadContext {
        if ($presented->scheme !== WorkloadProof::SCHEME) {
            throw new AuthenticationFailed('Workload proof scheme is not accepted.');
        }
        $parts = explode('.', $presented->material);
        if (count($parts) !== 3 || $parts[0] === '' || $parts[1] === '' || $parts[2] === '') {
            throw new AuthenticationFailed('Workload proof is not a compact RS256 JWS.');
        }
        try {
            $header = $this->object(Base64Url::decode($parts[0]));
            $claims = $this->object(Base64Url::decode($parts[1]));
            $rawSignature = Base64Url::decode($parts[2]);
        } catch (\InvalidArgumentException) {
            throw new AuthenticationFailed('Workload proof is not a compact RS256 JWS.');
        }
        $headerNames = array_keys($header);
        sort($headerNames);
        $algorithm = $header['alg'] ?? null;
        $keyId = $header['kid'] ?? null;
        if ($headerNames !== ['alg', 'kid'] || $algorithm !== Rs256::NAME || !is_string($keyId)) {
            throw new AuthenticationFailed('Workload proof algorithm or key id is not accepted.');
        }
        $this->requireClaimSet($claims);
        $audience = $this->stringClaim($claims, 'aud');
        $destination = $this->stringClaim($claims, 'dst');
        $instanceId = $this->stringClaim($claims, 'ins');
        $nonce = $this->stringClaim($claims, 'jti');
        $network = $this->stringClaim($claims, 'net');
        $subject = $this->stringClaim($claims, 'sub');
        $serviceId = $this->stringClaim($claims, 'svc');
        $expiresAt = $claims['exp'] ?? null;
        $issuedAt = $claims['iat'] ?? null;
        if (!is_int($expiresAt) || !is_int($issuedAt) || preg_match('/^[A-Za-z0-9_-]{16,128}$/', $nonce) !== 1) {
            throw new AuthenticationFailed('Workload proof timestamps or nonce are invalid.');
        }
        try {
            $credentialId = new CredentialId($subject);
        } catch (InvalidContractException) {
            throw new AuthenticationFailed('Workload membership is not trusted.');
        }
        $stored = $this->memberships->find($expected->expectedNetwork, $credentialId);
        if ($stored === null || $keyId !== $stored->credential->publicKeyId->value) {
            throw new AuthenticationFailed('Workload membership is not trusted.');
        }
        try {
            RsaPublicKey::fromPem($stored->publicPem)->verifySha256($parts[0] . '.' . $parts[1], $rawSignature);
        } catch (MembershipRejected) {
            throw new AuthenticationFailed('Workload proof signature is not valid.');
        }
        if ($network !== $expected->expectedNetwork->value || $network !== $stored->credential->networkId->value) {
            throw new AuthenticationFailed('Workload network does not match.');
        }
        if ($audience !== $expected->audience) {
            throw new AuthenticationFailed('Workload audience does not match.');
        }
        if ($destination !== $expected->destinationService->value) {
            throw new AuthenticationFailed('Workload destination does not match.');
        }
        if (
            $serviceId !== $stored->credential->serviceId->value
            || $instanceId !== $stored->credential->instanceId->value
            || $subject !== $stored->credential->credentialId->value
        ) {
            throw new AuthenticationFailed('Workload credential identity does not match.');
        }
        $binding = $claims['bnd'] ?? null;
        if ($expected->requestBinding !== null) {
            if (!is_string($binding) || !hash_equals($expected->requestBinding, $binding)) {
                throw new AuthenticationFailed('Workload request binding does not match.');
            }
        } elseif ($binding !== null) {
            throw new AuthenticationFailed('Workload proof is bound to a request.');
        }
        $now = $expected->now->instant->getTimestamp();
        if ($issuedAt > $now) {
            throw new AuthenticationFailed('Workload proof is not yet valid.');
        }
        if ($expiresAt - $issuedAt > WorkloadProof::MAX_LIFETIME_SECONDS) {
            throw new AuthenticationFailed('Workload proof lifetime exceeds the maximum.');
        }
        if ($expiresAt <= $now || $issuedAt >= $expiresAt) {
            throw new AuthenticationFailed('Workload proof has expired.');
        }
        $scoped = $this->revocations->observe($stored->credential, $expected->now);
        if ($scoped->networkId->value !== $stored->credential->networkId->value) {
            throw new AuthenticationFailed('Revocation information is not scoped to this network.');
        }
        $assessment = (new MembershipAssessor())->assess(
            $stored->document,
            $this->issuer,
            $expected->expectedNetwork,
            $expected->now,
            $scoped->observation,
        );
        if ($assessment->state !== MembershipState::Active) {
            throw new AuthenticationFailed('Workload membership is not active.');
        }
        try {
            $this->replays->accept(
                WorkloadReplay::id($stored->credential->networkId->value, $stored->credential->credentialId->value, $nonce),
                $expected->now,
            );
        } catch (ReplayRejectedException $exception) {
            throw new AuthenticationFailed('Workload proof was already accepted.', 0, $exception);
        }

        return new VerifiedWorkloadContext(
            $stored->credential->networkId,
            $stored->credential->serviceId,
            $stored->credential->instanceId,
            $stored->credential->credentialId,
        );
    }

    /** @param array<mixed> $claims */
    private function requireClaimSet(array $claims): void
    {
        $names = array_keys($claims);
        sort($names);
        $expected = ['aud', 'dst', 'exp', 'iat', 'ins', 'jti', 'net', 'sub', 'svc'];
        if (array_key_exists('bnd', $claims)) {
            $expected[] = 'bnd';
            sort($expected);
        }
        if ($names !== $expected) {
            throw new AuthenticationFailed('Workload proof claims are not the defined set.');
        }
    }

    /** @param array<mixed> $claims */
    private function stringClaim(array $claims, string $name): string
    {
        $value = $claims[$name] ?? null;
        if (!is_string($value) || $value === '') {
            throw new AuthenticationFailed('Workload proof claims are not the defined set.');
        }

        return $value;
    }

    /** @return array<mixed> */
    private function object(string $json): array
    {
        try {
            $decoded = json_decode($json, true, 8, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw new \InvalidArgumentException('Workload proof JSON is invalid.');
        }
        if (!is_array($decoded) || array_is_list($decoded)) {
            throw new \InvalidArgumentException('Workload proof JSON is invalid.');
        }

        return $decoded;
    }
}

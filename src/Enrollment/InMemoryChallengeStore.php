<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Enrollment;

use Gemvc\Mesh\Contracts\Exception\MembershipRejected;
use Gemvc\Mesh\Contracts\Identity\CredentialId;
use Gemvc\Mesh\Contracts\Identity\InstanceId;
use Gemvc\Mesh\Contracts\Identity\KeyId;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Identity\ServiceId;
use Gemvc\Mesh\Contracts\Security\ReplayGuard;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;
use Gemvc\Mesh\Identity\Crypto\Base64Url;

/**
 * Process-local challenge store for tests and a single local process.
 *
 * It does not share state with another worker, process, or host.
 * Do not use it as distributed replay protection.
 * Single-use is delegated to the injected {@see ReplayGuard}, which is also replaceable.
 */
final class InMemoryChallengeStore implements ChallengeStore
{
    /** @var array<string, PendingChallenge> */
    private array $pending = [];

    public function __construct(
        private readonly ReplayGuard $replays,
        private readonly int $ttlSeconds,
    ) {
        if ($this->ttlSeconds < 1 || $this->ttlSeconds > 600) {
            throw new \InvalidArgumentException('Challenge lifetime must be 1 to 600 seconds.');
        }
    }

    public function issue(
        string $purpose,
        NetworkId $networkId,
        ServiceId $serviceId,
        InstanceId $instanceId,
        KeyId $memberKeyId,
        UtcTimestamp $now,
        ?CredentialId $credentialId,
    ): string {
        EnrollmentChallenge::assertPurpose($purpose);
        $expiresAt = $now->instant->getTimestamp() + $this->ttlSeconds;
        $credential = $credentialId === null ? '' : $credentialId->value;
        $binding = EnrollmentChallenge::binding($purpose, $networkId, $serviceId, $instanceId, $memberKeyId, $credential);
        $token = EnrollmentChallenge::token($purpose, $binding, $expiresAt, Base64Url::encode(random_bytes(32)));
        if (isset($this->pending[$token])) {
            throw new MembershipRejected('Enrollment challenge could not be issued.');
        }
        $this->pending[$token] = new PendingChallenge(
            $purpose,
            $networkId,
            $serviceId,
            $instanceId,
            $memberKeyId,
            $expiresAt,
            $binding,
            $credential,
        );

        return $token;
    }

    public function consume(
        string $token,
        string $purpose,
        NetworkId $networkId,
        ServiceId $serviceId,
        InstanceId $instanceId,
        KeyId $memberKeyId,
        UtcTimestamp $now,
        ?CredentialId $credentialId,
    ): void {
        $pending = $this->pending[$token] ?? null;
        if (!$pending instanceof PendingChallenge) {
            throw new MembershipRejected('Enrollment challenge is unknown.');
        }
        $credential = $credentialId === null ? '' : $credentialId->value;
        $binding = EnrollmentChallenge::binding($purpose, $networkId, $serviceId, $instanceId, $memberKeyId, $credential);
        $parsed = self::parse($token);
        if (
            $pending->purpose !== $purpose
            || $pending->networkId->value !== $networkId->value
            || $pending->serviceId->value !== $serviceId->value
            || $pending->instanceId->value !== $instanceId->value
            || $pending->memberKeyId->value !== $memberKeyId->value
            || $pending->credentialId !== $credential
            || !hash_equals($pending->binding, $binding)
            || !hash_equals($parsed['b'], $binding)
            || $parsed['p'] !== $purpose
            || $parsed['e'] !== $pending->expiresAt
            || $parsed['v'] !== 1
        ) {
            throw new MembershipRejected('Enrollment challenge does not match the requested membership.');
        }
        if ($now->instant->getTimestamp() >= $pending->expiresAt) {
            throw new MembershipRejected('Enrollment challenge has expired.');
        }
        $this->replays->accept($token, $now);
    }

    /** @return array{b: string, e: int, p: string, v: int} */
    private static function parse(string $token): array
    {
        try {
            $decoded = json_decode($token, true, 8, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw new MembershipRejected('Enrollment challenge is unknown.');
        }
        if (!is_array($decoded) || array_is_list($decoded)) {
            throw new MembershipRejected('Enrollment challenge is unknown.');
        }
        $names = array_keys($decoded);
        sort($names);
        if ($names !== ['b', 'e', 'p', 'u', 'v']) {
            throw new MembershipRejected('Enrollment challenge is unknown.');
        }
        $binding = $decoded['b'] ?? null;
        $expiresAt = $decoded['e'] ?? null;
        $purpose = $decoded['p'] ?? null;
        $nonce = $decoded['u'] ?? null;
        $version = $decoded['v'] ?? null;
        if (
            !is_string($binding) || preg_match('/^[a-f0-9]{64}$/', $binding) !== 1
            || !is_int($expiresAt)
            || !is_string($purpose)
            || !is_string($nonce) || preg_match('/^[A-Za-z0-9_-]{43}$/', $nonce) !== 1
            || $version !== 1
        ) {
            throw new MembershipRejected('Enrollment challenge is unknown.');
        }

        return ['b' => $binding, 'e' => $expiresAt, 'p' => $purpose, 'v' => 1];
    }
}

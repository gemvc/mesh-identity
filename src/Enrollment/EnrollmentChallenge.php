<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Enrollment;

use Gemvc\Mesh\Contracts\Exception\MembershipRejected;
use Gemvc\Mesh\Contracts\Identity\InstanceId;
use Gemvc\Mesh\Contracts\Identity\KeyId;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Identity\ServiceId;

/**
 * The signed enrollment challenge.
 *
 * The challenge string is at most 256 characters, so the identity is not copied into it.
 * The signed JSON carries a SHA-256 of the canonical identity, the purpose, the expiry,
 * and a random nonce. The authority also stores that binding and will not consume a
 * challenge for a different network, service, instance, member key, or purpose.
 */
final class EnrollmentChallenge
{
    public const ENROLL = 'enroll';

    public const RENEW = 'renew';

    public static function binding(
        string $purpose,
        NetworkId $network,
        ServiceId $service,
        InstanceId $instance,
        KeyId $key,
        string $credentialId,
    ): string {
        self::assertPurpose($purpose);
        $json = json_encode(
            [
                'c' => $credentialId,
                'i' => $instance->value,
                'k' => $key->value,
                'n' => $network->value,
                'p' => $purpose,
                's' => $service->value,
            ],
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE
        );

        return hash('sha256', $json);
    }

    public static function token(string $purpose, string $binding, int $expiresAt, string $nonce): string
    {
        self::assertPurpose($purpose);
        if (preg_match('/^[a-f0-9]{64}$/', $binding) !== 1) {
            throw new MembershipRejected('Enrollment challenge binding is invalid.');
        }
        if (preg_match('/^[A-Za-z0-9_-]{43}$/', $nonce) !== 1) {
            throw new MembershipRejected('Enrollment challenge nonce is invalid.');
        }
        if ($expiresAt < 1) {
            throw new MembershipRejected('Enrollment challenge expiry is invalid.');
        }
        $json = json_encode(
            ['b' => $binding, 'e' => $expiresAt, 'p' => $purpose, 'u' => $nonce, 'v' => 1],
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES
        );
        if (strlen($json) > 256) {
            throw new MembershipRejected('Enrollment challenge exceeds 256 characters.');
        }

        return $json;
    }

    public static function assertPurpose(string $purpose): void
    {
        if ($purpose !== self::ENROLL && $purpose !== self::RENEW) {
            throw new MembershipRejected('Enrollment challenge purpose is not recognized.');
        }
    }
}

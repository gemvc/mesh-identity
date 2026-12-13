<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Delegation;

use Gemvc\Mesh\Contracts\Delegation\GrantId;
use Gemvc\Mesh\Contracts\Delegation\UserDelegationClaims;
use Gemvc\Mesh\Contracts\Exception\AuthenticationFailed;
use Gemvc\Mesh\Contracts\Exception\InvalidContractException;
use Gemvc\Mesh\Contracts\Identity\CredentialId;
use Gemvc\Mesh\Contracts\Identity\InstanceId;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Identity\ServiceId;

/**
 * Reconstructs {@see UserDelegationClaims} only from bytes that {@see UserDelegationClaims::canonicalJson()} would emit.
 */
final class CanonicalUserDelegation
{
    public static function decode(string $payloadJson): UserDelegationClaims
    {
        try {
            $decoded = json_decode($payloadJson, true, 8, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw new AuthenticationFailed('User delegation payload is not JSON.');
        }
        if (!is_array($decoded) || array_is_list($decoded)) {
            throw new AuthenticationFailed('User delegation payload must be a JSON object.');
        }
        $claims = self::fromArray($decoded);
        if ($claims->canonicalJson() !== $payloadJson) {
            throw new AuthenticationFailed('User delegation payload is not canonical.');
        }

        return $claims;
    }

    /** @param array<mixed> $decoded */
    private static function fromArray(array $decoded): UserDelegationClaims
    {
        $operation = self::stringField($decoded, 'op');
        $dot = strpos($operation, '.');
        if ($dot === false) {
            throw new AuthenticationFailed('User delegation operation is not accepted.');
        }
        try {
            return new UserDelegationClaims(
                new GrantId(self::stringField($decoded, 'gid')),
                new NetworkId(self::stringField($decoded, 'net')),
                new CredentialId(self::stringField($decoded, 'acr')),
                new ServiceId(self::stringField($decoded, 'act')),
                new InstanceId(self::stringField($decoded, 'ain')),
                self::stringField($decoded, 'sub'),
                self::stringField($decoded, 'uis'),
                self::optionalString($decoded, 'uat'),
                self::stringList($decoded, 'rol'),
                new ServiceId(self::stringField($decoded, 'aud')),
                substr($operation, 0, $dot),
                substr($operation, $dot + 1),
                self::stringList($decoded, 'scp'),
                self::optionalString($decoded, 'ten'),
                self::intField($decoded, 'iat'),
                self::intField($decoded, 'exp'),
                self::stringField($decoded, 'jti'),
                self::stringField($decoded, 'bnd'),
                self::intField($decoded, 'hlm'),
                self::intField($decoded, 'sue'),
            );
        } catch (InvalidContractException $exception) {
            throw new AuthenticationFailed('User delegation payload is not accepted.', 0, $exception);
        }
    }

    /** @param array<mixed> $decoded */
    private static function stringField(array $decoded, string $name): string
    {
        $value = $decoded[$name] ?? null;
        if (!is_string($value) || $value === '') {
            throw new AuthenticationFailed('User delegation payload is not accepted.');
        }

        return $value;
    }

    /** @param array<mixed> $decoded */
    private static function optionalString(array $decoded, string $name): ?string
    {
        if (!array_key_exists($name, $decoded) || $decoded[$name] === null) {
            return null;
        }
        if (!is_string($decoded[$name]) || $decoded[$name] === '') {
            throw new AuthenticationFailed('User delegation payload is not accepted.');
        }

        return $decoded[$name];
    }

    /** @param array<mixed> $decoded */
    private static function intField(array $decoded, string $name): int
    {
        $value = $decoded[$name] ?? null;
        if (!is_int($value)) {
            throw new AuthenticationFailed('User delegation payload is not accepted.');
        }

        return $value;
    }

    /**
     * @param array<mixed> $decoded
     * @return list<string>
     */
    private static function stringList(array $decoded, string $name): array
    {
        $value = $decoded[$name] ?? null;
        if (!is_array($value) || !array_is_list($value)) {
            throw new AuthenticationFailed('User delegation payload is not accepted.');
        }
        $out = [];
        foreach ($value as $item) {
            if (!is_string($item) || $item === '') {
                throw new AuthenticationFailed('User delegation payload is not accepted.');
            }
            $out[] = $item;
        }

        return $out;
    }
}

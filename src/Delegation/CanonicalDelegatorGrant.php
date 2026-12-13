<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Delegation;

use Gemvc\Mesh\Contracts\Delegation\DelegatorGrant;
use Gemvc\Mesh\Contracts\Delegation\GrantId;
use Gemvc\Mesh\Contracts\Delegation\TenantRestriction;
use Gemvc\Mesh\Contracts\Exception\AuthenticationFailed;
use Gemvc\Mesh\Contracts\Exception\InvalidContractException;
use Gemvc\Mesh\Contracts\Identity\CredentialId;
use Gemvc\Mesh\Contracts\Identity\InstanceId;
use Gemvc\Mesh\Contracts\Identity\KeyId;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Identity\ServiceId;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;

/**
 * Reconstructs a {@see DelegatorGrant} only from bytes that {@see DelegatorGrant::canonicalJson()} would emit.
 */
final class CanonicalDelegatorGrant
{
    public static function decode(string $payloadJson): DelegatorGrant
    {
        try {
            $decoded = json_decode($payloadJson, true, 8, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw new AuthenticationFailed('Delegator grant payload is not JSON.');
        }
        if (!is_array($decoded) || array_is_list($decoded)) {
            throw new AuthenticationFailed('Delegator grant payload must be a JSON object.');
        }
        $grant = self::fromArray($decoded);
        if ($grant->canonicalJson() !== $payloadJson) {
            throw new AuthenticationFailed('Delegator grant payload is not canonical.');
        }

        return $grant;
    }

    /** @param array<mixed> $decoded */
    private static function fromArray(array $decoded): DelegatorGrant
    {
        try {
            return new DelegatorGrant(
                new GrantId(self::stringField($decoded, 'grant_id')),
                self::intField($decoded, 'grant_version'),
                new NetworkId(self::stringField($decoded, 'network_id')),
                new CredentialId(self::stringField($decoded, 'subject_credential_id')),
                new ServiceId(self::stringField($decoded, 'subject_service_id')),
                new InstanceId(self::stringField($decoded, 'subject_instance_id')),
                new KeyId(self::stringField($decoded, 'subject_public_key_id')),
                new KeyId(self::stringField($decoded, 'issuer_key_id')),
                self::stringList($decoded, 'trusted_user_issuers'),
                self::stringList($decoded, 'max_permissions'),
                self::stringList($decoded, 'allowed_destination_services'),
                self::stringList($decoded, 'allowed_operations'),
                TenantRestriction::fromWire(self::optionalString($decoded, 'max_tenant')),
                self::intField($decoded, 'max_ttl_seconds'),
                self::intField($decoded, 'max_hop_limit'),
                UtcTimestamp::parse(self::stringField($decoded, 'not_before')),
                UtcTimestamp::parse(self::stringField($decoded, 'not_after')),
            );
        } catch (InvalidContractException $exception) {
            throw new AuthenticationFailed('Delegator grant payload is not accepted.', 0, $exception);
        }
    }

    /** @param array<mixed> $decoded */
    private static function stringField(array $decoded, string $name): string
    {
        $value = $decoded[$name] ?? null;
        if (!is_string($value) || $value === '') {
            throw new AuthenticationFailed('Delegator grant payload is not accepted.');
        }

        return $value;
    }

    /** @param array<mixed> $decoded */
    private static function optionalString(array $decoded, string $name): ?string
    {
        if (!array_key_exists($name, $decoded) || $decoded[$name] === null) {
            return null;
        }
        if (!is_string($decoded[$name])) {
            throw new AuthenticationFailed('Delegator grant payload is not accepted.');
        }

        return $decoded[$name];
    }

    /** @param array<mixed> $decoded */
    private static function intField(array $decoded, string $name): int
    {
        $value = $decoded[$name] ?? null;
        if (!is_int($value)) {
            throw new AuthenticationFailed('Delegator grant payload is not accepted.');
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
            throw new AuthenticationFailed('Delegator grant payload is not accepted.');
        }
        $out = [];
        foreach ($value as $item) {
            if (!is_string($item)) {
                throw new AuthenticationFailed('Delegator grant payload is not accepted.');
            }
            $out[] = $item;
        }

        return $out;
    }
}

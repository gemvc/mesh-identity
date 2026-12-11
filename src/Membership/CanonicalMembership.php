<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Membership;

use Gemvc\Mesh\Contracts\Exception\InvalidContractException;
use Gemvc\Mesh\Contracts\Exception\MembershipRejected;
use Gemvc\Mesh\Contracts\Identity\CredentialId;
use Gemvc\Mesh\Contracts\Identity\InstanceId;
use Gemvc\Mesh\Contracts\Identity\KeyId;
use Gemvc\Mesh\Contracts\Identity\MembershipCredential;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Identity\ServiceId;
use Gemvc\Mesh\Contracts\Node\CapabilitySet;
use Gemvc\Mesh\Contracts\Node\NodeCapability;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;

/**
 * Deterministic JSON for a membership credential.
 *
 * Object keys are alphabetical. There is no insignificant whitespace.
 * `authorized_capabilities` keeps the credential's order. Timestamps are whole UTC seconds
 * with a `Z` suffix. `membership_version` is 2. `public_key_id` is the member key and
 * `issuer_key_id` is the authority. {@see decode()} accepts only bytes that {@see encode()}
 * would produce. A 0.1.0 payload, which has no issuer, is rejected and is not rewritten.
 */
final class CanonicalMembership
{
    public const VERSION = 2;

    /** @var list<string> */
    private const FIELDS = [
        'authorized_capabilities',
        'credential_id',
        'instance_id',
        'issuer_key_id',
        'membership_version',
        'network_id',
        'not_after',
        'not_before',
        'public_key_id',
        'service_id',
    ];

    public static function encode(MembershipCredential $credential): string
    {
        $capabilities = [];
        foreach ($credential->authorizedCapabilities->capabilities as $capability) {
            $capabilities[] = $capability->value;
        }
        $payload = [
            'authorized_capabilities' => $capabilities,
            'credential_id' => $credential->credentialId->value,
            'instance_id' => $credential->instanceId->value,
            'issuer_key_id' => $credential->issuerKeyId->value,
            'membership_version' => self::VERSION,
            'network_id' => $credential->networkId->value,
            'not_after' => self::stamp($credential->notAfter),
            'not_before' => self::stamp($credential->notBefore),
            'public_key_id' => $credential->publicKeyId->value,
            'service_id' => $credential->serviceId->value,
        ];

        return json_encode($payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    }

    public static function decode(string $payloadJson): MembershipCredential
    {
        $decoded = json_decode($payloadJson, true, 8);
        if (!is_array($decoded) || array_is_list($decoded)) {
            throw new MembershipRejected('Membership payload must be a JSON object.');
        }
        if (!array_key_exists('issuer_key_id', $decoded) || !array_key_exists('membership_version', $decoded)) {
            throw new MembershipRejected('Membership payload has no issuer identity. The 0.1.0 membership format is rejected.');
        }
        if ($decoded['membership_version'] !== self::VERSION) {
            throw new MembershipRejected('Unsupported membership_version.');
        }
        $names = array_keys($decoded);
        $sorted = $names;
        sort($sorted);
        $expected = self::FIELDS;
        sort($expected);
        if ($sorted !== $expected) {
            throw new MembershipRejected('Membership payload fields are not the membership credential set.');
        }
        try {
            $credential = self::credentialFrom($decoded);
        } catch (InvalidContractException $exception) {
            throw new MembershipRejected($exception->getMessage(), 0, $exception);
        }
        if (self::encode($credential) !== $payloadJson) {
            throw new MembershipRejected('Membership payload is not the canonical JSON form.');
        }

        return $credential;
    }

    /** @param array<mixed> $decoded */
    private static function credentialFrom(array $decoded): MembershipCredential
    {
        $capabilities = $decoded['authorized_capabilities'] ?? null;
        if (!is_array($capabilities) || !array_is_list($capabilities)) {
            throw new MembershipRejected('authorized_capabilities must be a list.');
        }
        $authorized = [];
        foreach ($capabilities as $capability) {
            if (!is_string($capability)) {
                throw new MembershipRejected('authorized_capabilities must be capability names.');
            }
            try {
                $authorized[] = NodeCapability::from($capability);
            } catch (\ValueError) {
                throw new MembershipRejected('Membership payload contains an unknown capability.');
            }
        }

        return new MembershipCredential(
            new CredentialId(self::stringField($decoded, 'credential_id')),
            new NetworkId(self::stringField($decoded, 'network_id')),
            new ServiceId(self::stringField($decoded, 'service_id')),
            new InstanceId(self::stringField($decoded, 'instance_id')),
            new KeyId(self::stringField($decoded, 'public_key_id')),
            new KeyId(self::stringField($decoded, 'issuer_key_id')),
            CapabilitySet::authorized($authorized),
            self::timeField($decoded, 'not_before'),
            self::timeField($decoded, 'not_after'),
        );
    }

    /** @param array<mixed> $decoded */
    private static function stringField(array $decoded, string $name): string
    {
        $value = $decoded[$name] ?? null;
        if (!is_string($value)) {
            throw new MembershipRejected('Membership field ' . $name . ' must be a string.');
        }

        return $value;
    }

    /** @param array<mixed> $decoded */
    private static function timeField(array $decoded, string $name): UtcTimestamp
    {
        $value = self::stringField($decoded, $name);
        if (preg_match('/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/', $value) !== 1) {
            throw new MembershipRejected('Membership field ' . $name . ' must be a whole UTC second ending in Z.');
        }

        return UtcTimestamp::parse($value);
    }

    private static function stamp(UtcTimestamp $timestamp): string
    {
        if ($timestamp->instant->format('u') !== '000000') {
            throw new MembershipRejected('Membership timestamps must be whole UTC seconds.');
        }

        return $timestamp->instant->format('Y-m-d\TH:i:s\Z');
    }
}

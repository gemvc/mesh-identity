<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Delegation;

use Gemvc\Mesh\Contracts\Delegation\DelegatorGrantRevoke;
use Gemvc\Mesh\Contracts\Delegation\GrantId;
use Gemvc\Mesh\Contracts\Exception\AuthenticationFailed;
use Gemvc\Mesh\Contracts\Exception\InvalidContractException;
use Gemvc\Mesh\Contracts\Identity\CredentialId;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;

/**
 * Issuer-signed snapshot of grant revocations for one network.
 *
 * An empty `revokes` list is verified absence only after the snapshot signature and freshness succeed.
 * Missing unsigned bytes are not this object.
 */
final readonly class CanonicalGrantRevocationSet
{
    public const KIND = 'delegator_grant_revocation_set';

    public const VERSION = 1;

    /**
     * @param list<DelegatorGrantRevoke> $revokes
     */
    public function __construct(
        public NetworkId $networkId,
        public UtcTimestamp $observedAt,
        public UtcTimestamp $freshUntil,
        public array $revokes,
    ) {
        if (!$freshUntil->isAfter($observedAt)) {
            throw new AuthenticationFailed('Grant revocation set freshness must be later than observedAt.');
        }
    }

    public function encode(): string
    {
        $revokes = [];
        foreach ($this->revokes as $revoke) {
            $decoded = json_decode($revoke->canonicalJson(), true, 8, JSON_THROW_ON_ERROR);
            if (!is_array($decoded)) {
                throw new AuthenticationFailed('Grant revoke payload is not JSON.');
            }
            $revokes[] = $decoded;
        }

        return json_encode(
            [
                'fresh_until' => $this->freshUntil->instant->format('Y-m-d\TH:i:s\Z'),
                'grant_revocation_set_version' => self::VERSION,
                'kind' => self::KIND,
                'network_id' => $this->networkId->value,
                'observed_at' => $this->observedAt->instant->format('Y-m-d\TH:i:s\Z'),
                'revokes' => $revokes,
            ],
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE
        );
    }

    public static function decode(string $payloadJson): self
    {
        try {
            $decoded = json_decode($payloadJson, true, 16, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw new AuthenticationFailed('Grant revocation set is not JSON.');
        }
        if (!is_array($decoded) || array_is_list($decoded)) {
            throw new AuthenticationFailed('Grant revocation set must be a JSON object.');
        }
        $kind = $decoded['kind'] ?? null;
        $version = $decoded['grant_revocation_set_version'] ?? null;
        $network = $decoded['network_id'] ?? null;
        $observed = $decoded['observed_at'] ?? null;
        $fresh = $decoded['fresh_until'] ?? null;
        $revokes = $decoded['revokes'] ?? null;
        if (
            $kind !== self::KIND
            || $version !== self::VERSION
            || !is_string($network)
            || !is_string($observed)
            || !is_string($fresh)
            || !is_array($revokes)
            || !array_is_list($revokes)
        ) {
            throw new AuthenticationFailed('Grant revocation set payload is not accepted.');
        }
        try {
            $items = [];
            foreach ($revokes as $item) {
                if (!is_array($item) || array_is_list($item)) {
                    throw new AuthenticationFailed('Grant revocation set payload is not accepted.');
                }
                $items[] = new DelegatorGrantRevoke(
                    self::stringField($item, 'serial'),
                    new GrantId(self::stringField($item, 'grant_id')),
                    new CredentialId(self::stringField($item, 'subject_credential_id')),
                    UtcTimestamp::parse(self::stringField($item, 'effective_at')),
                );
            }
            $set = new self(
                new NetworkId($network),
                UtcTimestamp::parse($observed),
                UtcTimestamp::parse($fresh),
                $items,
            );
        } catch (InvalidContractException $exception) {
            throw new AuthenticationFailed('Grant revocation set payload is not accepted.', 0, $exception);
        }
        if ($set->encode() !== $payloadJson) {
            throw new AuthenticationFailed('Grant revocation set payload is not canonical.');
        }

        return $set;
    }

    /** @param array<mixed> $decoded */
    private static function stringField(array $decoded, string $name): string
    {
        $value = $decoded[$name] ?? null;
        if (!is_string($value) || $value === '') {
            throw new AuthenticationFailed('Grant revocation set payload is not accepted.');
        }

        return $value;
    }
}

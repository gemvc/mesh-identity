<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Delegation;

use Gemvc\Mesh\Contracts\Delegation\DelegatorGrantRevoke;
use Gemvc\Mesh\Contracts\Delegation\GrantId;
use Gemvc\Mesh\Contracts\Exception\AuthenticationFailed;
use Gemvc\Mesh\Contracts\Exception\InvalidContractException;
use Gemvc\Mesh\Contracts\Exception\MembershipRejected;
use Gemvc\Mesh\Contracts\Identity\CredentialId;
use Gemvc\Mesh\Contracts\Identity\KeyId;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Identity\TrustAnchor;
use Gemvc\Mesh\Contracts\Security\Signature;
use Gemvc\Mesh\Contracts\Security\SignedDocument;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;
use Gemvc\Mesh\Identity\Crypto\Rs256;
use Gemvc\Mesh\Identity\Jws\Rs256SignatureVerifier;

/**
 * Process-restart durable grant revocation. The file is local trusted state (mode 0600).
 *
 * Deleting this file is a destructive reset: the verifier is unavailable until a signed set is loaded.
 */
final class FileGrantRevocationCheckpoint implements GrantRevocationCheckpoint
{
    public function __construct(private readonly string $path)
    {
        if ($this->path === '' || str_contains($this->path, "\0")) {
            throw new \InvalidArgumentException('Grant revocation checkpoint path is invalid.');
        }
    }

    public function restore(TrustAnchor $issuer): ?RestoredGrantRevocation
    {
        if (!is_file($this->path)) {
            return null;
        }
        $raw = file_get_contents($this->path);
        if (!is_string($raw) || $raw === '') {
            throw new AuthenticationFailed('Grant revocation checkpoint could not be read.');
        }
        try {
            $decoded = json_decode($raw, true, 32, JSON_THROW_ON_ERROR);
        } catch (\JsonException $exception) {
            throw new AuthenticationFailed('Grant revocation checkpoint is not JSON.', 0, $exception);
        }
        if (!is_array($decoded) || array_is_list($decoded)) {
            throw new AuthenticationFailed('Grant revocation checkpoint is not accepted.');
        }
        $payload = $decoded['last_signed_payload'] ?? null;
        $jws = $decoded['last_detached_jws'] ?? null;
        $kid = $decoded['last_kid'] ?? null;
        $alg = $decoded['last_alg'] ?? null;
        $highWater = $decoded['high_water_observed_at'] ?? null;
        $network = $decoded['network_id'] ?? null;
        $freshUntil = $decoded['fresh_until'] ?? null;
        $observedAt = $decoded['observed_at'] ?? null;
        $revokes = $decoded['revokes'] ?? null;
        if (
            !is_string($payload)
            || !is_string($jws)
            || !is_string($kid)
            || $alg !== Rs256::NAME
            || !is_string($highWater)
            || !is_string($network)
            || !is_string($freshUntil)
            || !is_string($observedAt)
            || !is_array($revokes)
            || !array_is_list($revokes)
        ) {
            throw new AuthenticationFailed('Grant revocation checkpoint is not accepted.');
        }
        try {
            $document = new SignedDocument($payload, new Signature(new KeyId($kid), Rs256::NAME, $jws), 1);
            (new Rs256SignatureVerifier())->verify($document, $issuer);
            $freshness = CanonicalGrantRevocationSet::decode($payload);
        } catch (MembershipRejected | AuthenticationFailed | InvalidContractException $exception) {
            throw new AuthenticationFailed('Grant revocation checkpoint signature is not valid.', 0, $exception);
        }
        if (
            $freshness->networkId->value !== $network
            || $freshness->observedAt->instant->format('Y-m-d\TH:i:s\Z') !== $observedAt
            || $freshness->freshUntil->instant->format('Y-m-d\TH:i:s\Z') !== $freshUntil
        ) {
            throw new AuthenticationFailed('Grant revocation checkpoint is not accepted.');
        }
        $tombstones = $freshness->revokes;
        try {
            foreach ($revokes as $item) {
                if (!is_array($item) || array_is_list($item)) {
                    throw new AuthenticationFailed('Grant revocation checkpoint is not accepted.');
                }
                $tombstones[] = new DelegatorGrantRevoke(
                    self::stringField($item, 'serial'),
                    new GrantId(self::stringField($item, 'grant_id')),
                    new CredentialId(self::stringField($item, 'subject_credential_id')),
                    UtcTimestamp::parse(self::stringField($item, 'effective_at')),
                );
            }
        } catch (InvalidContractException $exception) {
            throw new AuthenticationFailed('Grant revocation checkpoint is not accepted.', 0, $exception);
        }
        $merged = [];
        foreach ($tombstones as $revoke) {
            $key = $revoke->grantId->value . "\0" . $revoke->subjectCredentialId->value;
            $current = $merged[$key] ?? null;
            if ($current === null || $revoke->effectiveAt->isBefore($current->effectiveAt)) {
                $merged[$key] = $revoke;
            }
        }

        return new RestoredGrantRevocation($freshness, array_values($merged), UtcTimestamp::parse($highWater));
    }

    /**
     * @param list<DelegatorGrantRevoke> $tombstones
     */
    public function persist(
        SignedDocument $lastSignedSet,
        CanonicalGrantRevocationSet $freshness,
        array $tombstones,
        UtcTimestamp $highWaterObservedAt,
    ): void {
        $revokes = [];
        foreach ($tombstones as $revoke) {
            $decoded = json_decode($revoke->canonicalJson(), true, 8, JSON_THROW_ON_ERROR);
            if (!is_array($decoded)) {
                throw new AuthenticationFailed('Grant revoke payload is not JSON.');
            }
            $revokes[] = $decoded;
        }
        $payload = json_encode(
            [
                'fresh_until' => $freshness->freshUntil->instant->format('Y-m-d\TH:i:s\Z'),
                'high_water_observed_at' => $highWaterObservedAt->instant->format('Y-m-d\TH:i:s\Z'),
                'last_alg' => $lastSignedSet->signature->algorithm,
                'last_detached_jws' => $lastSignedSet->signature->detachedJws,
                'last_kid' => $lastSignedSet->signature->keyId->value,
                'last_signed_payload' => $lastSignedSet->payloadJson,
                'network_id' => $freshness->networkId->value,
                'observed_at' => $freshness->observedAt->instant->format('Y-m-d\TH:i:s\Z'),
                'revokes' => $revokes,
            ],
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE
        );
        $dir = dirname($this->path);
        if (!is_dir($dir) && !mkdir($dir, 0700, true) && !is_dir($dir)) {
            throw new AuthenticationFailed('Grant revocation checkpoint directory could not be created.');
        }
        $tmp = $this->path . '.tmp';
        if (file_put_contents($tmp, $payload) === false) {
            throw new AuthenticationFailed('Grant revocation checkpoint could not be written.');
        }
        chmod($tmp, 0600);
        if (!rename($tmp, $this->path)) {
            throw new AuthenticationFailed('Grant revocation checkpoint could not be replaced.');
        }
    }

    /** @param array<mixed> $decoded */
    private static function stringField(array $decoded, string $name): string
    {
        $value = $decoded[$name] ?? null;
        if (!is_string($value) || $value === '') {
            throw new AuthenticationFailed('Grant revocation checkpoint is not accepted.');
        }

        return $value;
    }
}

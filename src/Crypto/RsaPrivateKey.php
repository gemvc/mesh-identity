<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Crypto;

use Gemvc\Mesh\Contracts\Exception\MembershipRejected;

/**
 * RSA private key material that stays inside this object.
 * Debug output, JSON, and serialization do not reveal the PEM.
 * Callers must not log the PEM they pass in.
 */
final readonly class RsaPrivateKey
{
    private string $pem;

    public function __construct(string $pem)
    {
        self::clearErrors();
        $key = openssl_pkey_get_private($pem);
        if ($key === false) {
            self::clearErrors();
            throw new MembershipRejected('RSA private key could not be read.');
        }
        $details = openssl_pkey_get_details($key);
        self::clearErrors();
        if (!is_array($details) || ($details['type'] ?? null) !== OPENSSL_KEYTYPE_RSA) {
            throw new MembershipRejected('RSA private key could not be read.');
        }
        $bits = $details['bits'] ?? 0;
        if (!is_int($bits) || $bits < RsaPublicKey::MINIMUM_BITS) {
            throw new MembershipRejected('RSA private key must be at least 2048 bits.');
        }
        $rsa = $details['rsa'] ?? null;
        if (!is_array($rsa) || !array_key_exists('d', $rsa)) {
            throw new MembershipRejected('RSA private key could not be read.');
        }
        $this->pem = $pem;
    }

    /**
     * RSASSA-PKCS1-v1_5 SHA-256 over the exact input bytes. OpenSSL performs the algorithm.
     */
    public function signSha256(string $data): string
    {
        if ($data === '') {
            throw new MembershipRejected('Signing input must not be empty.');
        }
        self::clearErrors();
        $key = openssl_pkey_get_private($this->pem);
        if ($key === false) {
            self::clearErrors();
            throw new MembershipRejected('RSA private key could not be read.');
        }
        $signature = '';
        $signed = openssl_sign($data, $signature, $key, OPENSSL_ALGO_SHA256);
        self::clearErrors();
        if ($signed !== true || $signature === '') {
            throw new MembershipRejected('RSA signature operation failed.');
        }

        return $signature;
    }

    /** @return array{key: string} */
    public function __debugInfo(): array
    {
        return ['key' => 'redacted'];
    }

    /** @return array{} */
    public function __serialize(): array
    {
        throw new \LogicException('RSA private keys cannot be serialized.');
    }

    /** @param array<string, mixed> $data */
    public function __unserialize(array $data): void
    {
        throw new \LogicException('RSA private keys cannot be unserialized.');
    }

    private static function clearErrors(): void
    {
        while (openssl_error_string() !== false) {
        }
    }
}

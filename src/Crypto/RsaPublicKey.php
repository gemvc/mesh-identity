<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Crypto;

use Gemvc\Mesh\Contracts\Exception\MembershipRejected;

/**
 * An RSA public key that OpenSSL has parsed. The PEM held here is public material.
 * A private key, a non-RSA key, or a key shorter than {@see MINIMUM_BITS} is rejected.
 */
final readonly class RsaPublicKey
{
    public const MINIMUM_BITS = 2048;

    private function __construct(private string $pem)
    {
    }

    public static function fromPem(string $pem): self
    {
        if (preg_match('/PRIVATE[ ]KEY/i', $pem) === 1) {
            throw new MembershipRejected('Private keys cannot be used as trust anchors.');
        }
        self::clearErrors();
        $key = openssl_pkey_get_public($pem);
        if ($key === false) {
            self::clearErrors();
            throw new MembershipRejected('Trust anchor public key is not an RSA public key.');
        }
        $details = openssl_pkey_get_details($key);
        self::clearErrors();
        if (!is_array($details) || ($details['type'] ?? null) !== OPENSSL_KEYTYPE_RSA) {
            throw new MembershipRejected('Trust anchor public key is not an RSA public key.');
        }
        $rsa = $details['rsa'] ?? null;
        if (!is_array($rsa) || array_key_exists('d', $rsa)) {
            throw new MembershipRejected('Private keys cannot be used as trust anchors.');
        }
        $bits = $details['bits'] ?? 0;
        if (!is_int($bits) || $bits < self::MINIMUM_BITS) {
            throw new MembershipRejected('RSA trust anchor must be at least 2048 bits.');
        }
        $publicPem = $details['key'] ?? null;
        if (!is_string($publicPem) || !str_contains($publicPem, 'PUBLIC KEY') || preg_match('/PRIVATE[ ]KEY/i', $publicPem) === 1) {
            throw new MembershipRejected('RSA public key extraction failed.');
        }

        return new self($publicPem);
    }

    public function pem(): string
    {
        return $this->pem;
    }

    public function verifySha256(string $data, string $signature): void
    {
        if ($data === '' || $signature === '') {
            throw new MembershipRejected('Signature verification failed.');
        }
        self::clearErrors();
        $key = openssl_pkey_get_public($this->pem);
        if ($key === false) {
            self::clearErrors();
            throw new MembershipRejected('Trust anchor public key is not readable.');
        }
        $result = openssl_verify($data, $signature, $key, OPENSSL_ALGO_SHA256);
        self::clearErrors();
        if ($result !== 1) {
            throw new MembershipRejected('Signature verification failed.');
        }
    }

    private static function clearErrors(): void
    {
        while (openssl_error_string() !== false) {
        }
    }
}

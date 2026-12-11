<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Crypto;

use Gemvc\Mesh\Contracts\Exception\MembershipRejected;

/** Generates an RSA key pair with OpenSSL and extracts the public PEM. The private key is not exported from the pair. */
final readonly class RsaKeyPair
{
    private function __construct(
        private RsaPrivateKey $privateKey,
        private string $publicPem,
    ) {
    }

    public static function generate(int $bits = RsaPublicKey::MINIMUM_BITS): self
    {
        if (!in_array($bits, [2048, 3072, 4096], true)) {
            throw new MembershipRejected('RSA key size must be 2048, 3072, or 4096 bits.');
        }
        self::clearErrors();
        $key = openssl_pkey_new([
            'private_key_bits' => $bits,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);
        if ($key === false) {
            self::clearErrors();
            throw new MembershipRejected('RSA key generation failed.');
        }
        $privatePem = '';
        $exported = openssl_pkey_export($key, $privatePem);
        $details = openssl_pkey_get_details($key);
        self::clearErrors();
        if ($exported !== true || $privatePem === '' || !is_array($details)) {
            throw new MembershipRejected('RSA key generation failed.');
        }
        $publicPem = $details['key'] ?? null;
        if (!is_string($publicPem) || !str_contains($publicPem, 'PUBLIC KEY') || str_contains($publicPem, 'PRIVATE KEY')) {
            throw new MembershipRejected('RSA public key extraction failed.');
        }

        return new self(new RsaPrivateKey($privatePem), $publicPem);
    }

    public function privateKey(): RsaPrivateKey
    {
        return $this->privateKey;
    }

    public function publicPem(): string
    {
        return $this->publicPem;
    }

    private static function clearErrors(): void
    {
        while (openssl_error_string() !== false) {
        }
    }
}

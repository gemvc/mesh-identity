<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Tests\Unit;

use Gemvc\Mesh\Contracts\Exception\MembershipRejected;
use Gemvc\Mesh\Identity\Crypto\RsaKeyPair;
use Gemvc\Mesh\Identity\Crypto\RsaPrivateKey;
use Gemvc\Mesh\Identity\Crypto\RsaPublicKey;
use PHPUnit\Framework\TestCase;

final class RsaKeyPairTest extends TestCase
{
    public function testGenerationExtractsAPublicKeyAndKeepsThePrivateKeyRedacted(): void
    {
        $pair = RsaKeyPair::generate();
        $public = RsaPublicKey::fromPem($pair->publicPem());

        self::assertStringContainsString('PUBLIC KEY', $public->pem());
        self::assertStringNotContainsString('PRIVATE KEY', $public->pem());
        self::assertSame($public->pem(), RsaPublicKey::fromPem($public->pem())->pem());

        ob_start();
        var_dump($pair->privateKey());
        $dump = ob_get_clean();
        self::assertIsString($dump);
        self::assertStringNotContainsString('PRIVATE KEY', $dump);
        self::assertStringContainsString('redacted', $dump);
        self::assertSame('{}', json_encode($pair->privateKey(), JSON_THROW_ON_ERROR));
    }

    public function testShortKeysAreRejected(): void
    {
        $this->expectException(MembershipRejected::class);
        RsaKeyPair::generate(1024);
    }

    public function testPublicParserRejectsAPrivateKeyWithoutEchoingIt(): void
    {
        $generated = openssl_pkey_new([
            'private_key_bits' => 2048,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);
        self::assertNotFalse($generated);
        $pem = '';
        self::assertTrue(openssl_pkey_export($generated, $pem));

        try {
            RsaPublicKey::fromPem($pem);
            self::fail('A private key was accepted as a trust anchor.');
        } catch (MembershipRejected $exception) {
            self::assertStringNotContainsString('PRIVATE KEY', $exception->getMessage());
            self::assertStringNotContainsString($pem, $exception->getMessage());
        }
    }

    public function testPrivateKeyCannotBeSerialized(): void
    {
        $generated = openssl_pkey_new([
            'private_key_bits' => 2048,
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
        ]);
        self::assertNotFalse($generated);
        $pem = '';
        self::assertTrue(openssl_pkey_export($generated, $pem));
        $key = new RsaPrivateKey($pem);

        $this->expectException(\LogicException::class);
        serialize($key);
    }
}

<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Tests\Unit;

use Gemvc\Mesh\Contracts\Exception\MembershipRejected;
use Gemvc\Mesh\Contracts\Identity\KeyId;
use Gemvc\Mesh\Contracts\Identity\TrustAnchor;
use Gemvc\Mesh\Contracts\Security\Signature;
use Gemvc\Mesh\Contracts\Security\SignedDocument;
use Gemvc\Mesh\Contracts\Support\PublicMaterial;
use Gemvc\Mesh\Identity\Crypto\Base64Url;
use Gemvc\Mesh\Identity\Crypto\RsaKeyPair;
use Gemvc\Mesh\Identity\Jws\Rs256SignatureVerifier;
use Gemvc\Mesh\Identity\Jws\Rs256Signer;
use Gemvc\Mesh\Identity\Trust\Rs256TrustAnchors;
use PHPUnit\Framework\TestCase;

final class Rs256SignatureTest extends TestCase
{
    private static RsaKeyPair $pair;

    private static KeyId $keyId;

    public static function setUpBeforeClass(): void
    {
        self::$pair = RsaKeyPair::generate();
        self::$keyId = new KeyId('pay-2026');
    }

    public function testValidSignatureVerifiesAndOpenSslAgrees(): void
    {
        $payload = '{"hello":"mesh"}';
        $document = $this->document($payload);
        $anchor = $this->anchor();
        (new Rs256SignatureVerifier())->verify($document, $anchor);

        $parts = explode('..', $document->signature->detachedJws, 2);
        $signingInput = $parts[0] . '.' . Base64Url::encode($payload);
        $this->assertOpenSslVerifies(self::$pair->publicPem(), $signingInput, Base64Url::decode($document->signature->encodedSignature()));
        self::assertNotSame($document->signature->detachedJws, $document->signature->encodedSignature());
        self::assertStringNotContainsString(Base64Url::encode($payload), $document->signature->detachedJws);
    }

    public function testVerifierAcceptsASignatureProducedByOpenSslCli(): void
    {
        $directory = $this->tempDir();
        try {
            $this->openssl('openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out ' . escapeshellarg($directory . '/priv.pem'));
            $this->openssl('openssl pkey -in ' . escapeshellarg($directory . '/priv.pem') . ' -pubout -out ' . escapeshellarg($directory . '/pub.pem'));
            $payload = '{"probe":"cli"}';
            $headerJson = '{"alg":"RS256","kid":"pay-2026"}';
            $header = Base64Url::encode($headerJson);
            $signingInput = $header . '.' . Base64Url::encode($payload);
            file_put_contents($directory . '/input.txt', $signingInput);
            $this->openssl(
                'openssl dgst -sha256 -sign ' . escapeshellarg($directory . '/priv.pem')
                . ' -out ' . escapeshellarg($directory . '/sig.bin')
                . ' ' . escapeshellarg($directory . '/input.txt')
            );
            $raw = file_get_contents($directory . '/sig.bin');
            $publicPem = file_get_contents($directory . '/pub.pem');
            self::assertIsString($raw);
            self::assertIsString($publicPem);
            $document = new SignedDocument(
                $payload,
                new Signature(self::$keyId, 'RS256', $header . '..' . Base64Url::encode($raw)),
                1,
            );
            $anchor = Rs256TrustAnchors::create(self::$keyId, $publicPem);
            (new Rs256SignatureVerifier())->verify($document, $anchor);
            self::assertSame('RS256', $anchor->algorithm);
        } finally {
            $this->wipe($directory);
        }
    }

    public function testModifiedPayloadIsRejected(): void
    {
        $signed = $this->document('{"hello":"mesh"}');
        $tampered = new SignedDocument('{"hello":"mesh!"}', $signed->signature, 1);

        $this->expectException(MembershipRejected::class);
        $this->expectExceptionMessage('Signature verification failed.');
        (new Rs256SignatureVerifier())->verify($tampered, $this->anchor());
    }

    public function testWrongPublicKeyIsRejected(): void
    {
        $document = $this->document('{"hello":"mesh"}');
        $other = Rs256TrustAnchors::create(self::$keyId, RsaKeyPair::generate()->publicPem());

        $this->expectException(MembershipRejected::class);
        $this->expectExceptionMessage('Signature verification failed.');
        (new Rs256SignatureVerifier())->verify($document, $other);
    }

    public function testWrongAlgorithmIsRejectedBeforeTheHeaderCanSelectIt(): void
    {
        $document = $this->document('{"hello":"mesh"}');
        $anchor = new TrustAnchor(self::$keyId, 'EdDSA', new PublicMaterial(self::$pair->publicPem()));

        $this->expectException(MembershipRejected::class);
        $this->expectExceptionMessage('Unsupported signature algorithm.');
        (new Rs256SignatureVerifier())->verify($document, $anchor);
    }

    public function testSignatureMetadataNamingAnotherAlgorithmIsRejected(): void
    {
        $header = Base64Url::encode('{"alg":"HS256","kid":"pay-2026"}');
        $document = new SignedDocument(
            '{"hello":"mesh"}',
            new Signature(self::$keyId, 'HS256', $header . '..aaaa'),
            1,
        );

        $this->expectException(MembershipRejected::class);
        $this->expectExceptionMessage('Unsupported signature algorithm.');
        (new Rs256SignatureVerifier())->verify($document, $this->anchor());
    }

    public function testWrongKeyIdentifierIsRejected(): void
    {
        $document = $this->document('{"hello":"mesh"}');
        $anchor = Rs256TrustAnchors::create(new KeyId('other-key'), self::$pair->publicPem());

        $this->expectException(MembershipRejected::class);
        $this->expectExceptionMessage('Signature key id does not match the trust anchor.');
        (new Rs256SignatureVerifier())->verify($document, $anchor);
    }

    public function testUnencodedPayloadHeaderIsRejected(): void
    {
        $header = Base64Url::encode('{"alg":"RS256","b64":false,"kid":"pay-2026"}');
        $document = new SignedDocument(
            '{"hello":"mesh"}',
            new Signature(self::$keyId, 'RS256', $header . '..aaaa'),
            1,
        );

        $this->expectException(MembershipRejected::class);
        $this->expectExceptionMessage('Detached JWS protected header must contain only alg and kid.');
        (new Rs256SignatureVerifier())->verify($document, $this->anchor());
    }

    public function testSignerRefusesADifferentKeyId(): void
    {
        $this->expectException(MembershipRejected::class);
        $this->signer()->sign('{}', new KeyId('other-key'));
    }

    private function document(string $payload): SignedDocument
    {
        return new SignedDocument($payload, $this->signer()->sign($payload, self::$keyId), 1);
    }

    private function signer(): Rs256Signer
    {
        return new Rs256Signer(self::$keyId, self::$pair->privateKey());
    }

    private function anchor(): TrustAnchor
    {
        return Rs256TrustAnchors::create(self::$keyId, self::$pair->publicPem());
    }

    private function assertOpenSslVerifies(string $publicPem, string $signingInput, string $rawSignature): void
    {
        $directory = $this->tempDir();
        try {
            file_put_contents($directory . '/pub.pem', $publicPem);
            file_put_contents($directory . '/input.txt', $signingInput);
            file_put_contents($directory . '/sig.bin', $rawSignature);
            $this->openssl(
                'openssl dgst -sha256 -verify ' . escapeshellarg($directory . '/pub.pem')
                . ' -signature ' . escapeshellarg($directory . '/sig.bin')
                . ' ' . escapeshellarg($directory . '/input.txt')
            );
            self::assertFileDoesNotExist($directory . '/priv.pem');
        } finally {
            $this->wipe($directory);
        }
    }

    private function tempDir(): string
    {
        $directory = sys_get_temp_dir() . '/mesh-identity-' . bin2hex(random_bytes(8));
        mkdir($directory);

        return $directory;
    }

    private function openssl(string $command): void
    {
        $output = [];
        $code = 0;
        exec($command . ' 2>&1', $output, $code);
        self::assertSame(0, $code, implode("\n", $output));
    }

    private function wipe(string $directory): void
    {
        foreach (['priv.pem', 'pub.pem', 'input.txt', 'sig.bin'] as $name) {
            $path = $directory . '/' . $name;
            if (is_file($path)) {
                unlink($path);
            }
        }
        if (is_dir($directory)) {
            rmdir($directory);
        }
    }
}

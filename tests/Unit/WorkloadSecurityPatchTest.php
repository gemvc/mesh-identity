<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Tests\Unit;

use Gemvc\Mesh\Contracts\Exception\AuthenticationFailed;
use Gemvc\Mesh\Contracts\Exception\ReplayRejectedException;
use Gemvc\Mesh\Contracts\Identity\EnrollmentRequest;
use Gemvc\Mesh\Contracts\Identity\EnrollmentResult;
use Gemvc\Mesh\Contracts\Identity\InstanceId;
use Gemvc\Mesh\Contracts\Identity\KeyId;
use Gemvc\Mesh\Contracts\Identity\MembershipCredential;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Identity\ServiceId;
use Gemvc\Mesh\Contracts\Identity\TrustAnchor;
use Gemvc\Mesh\Contracts\Security\ReplayGuard;
use Gemvc\Mesh\Contracts\Security\UnverifiedMaterial;
use Gemvc\Mesh\Contracts\Security\WorkloadAuthenticationContext;
use Gemvc\Mesh\Contracts\Support\PublicMaterial;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;
use Gemvc\Mesh\Identity\Crypto\Base64Url;
use Gemvc\Mesh\Identity\Crypto\RsaKeyPair;
use Gemvc\Mesh\Identity\Enrollment\InMemoryChallengeStore;
use Gemvc\Mesh\Identity\Enrollment\InMemoryMembershipDirectory;
use Gemvc\Mesh\Identity\Enrollment\MemberKeyId;
use Gemvc\Mesh\Identity\Enrollment\Rs256Enrollment;
use Gemvc\Mesh\Identity\Jws\Rs256Signer;
use Gemvc\Mesh\Identity\Replay\InMemoryReplayGuard;
use Gemvc\Mesh\Identity\Tests\Support\ConfigurableAuthorizer;
use Gemvc\Mesh\Identity\Tests\Support\FixedClock;
use Gemvc\Mesh\Identity\Tests\Support\ScriptedRevocation;
use Gemvc\Mesh\Identity\Trust\Rs256TrustAnchors;
use Gemvc\Mesh\Identity\Workload\RequestBinding;
use Gemvc\Mesh\Identity\Workload\Rs256WorkloadAuthenticator;
use Gemvc\Mesh\Identity\Workload\WorkloadProof;
use Gemvc\Mesh\Identity\Workload\WorkloadReplay;
use PHPUnit\Framework\TestCase;

final class WorkloadSecurityPatchTest extends TestCase
{
    private static RsaKeyPair $authority;

    private static RsaKeyPair $nodeA;

    private static RsaKeyPair $nodeB;

    private static TrustAnchor $issuer;

    private FixedClock $clock;

    private InMemoryMembershipDirectory $directory;

    private Rs256Enrollment $enrollment;

    private Rs256WorkloadAuthenticator $authenticator;

    public static function setUpBeforeClass(): void
    {
        self::$authority = RsaKeyPair::generate();
        self::$nodeA = RsaKeyPair::generate();
        self::$nodeB = RsaKeyPair::generate();
        self::$issuer = Rs256TrustAnchors::create(new KeyId('issuer-2026'), self::$authority->publicPem());
    }

    protected function setUp(): void
    {
        $this->clock = new FixedClock(UtcTimestamp::parse('2026-06-01T00:00:00Z'));
        $this->directory = new InMemoryMembershipDirectory(self::$issuer);
        $this->enrollment = new Rs256Enrollment(
            self::$authority->privateKey(),
            self::$issuer,
            new ConfigurableAuthorizer(),
            new InMemoryChallengeStore(new InMemoryReplayGuard(), 60),
            $this->directory,
            new ScriptedRevocation(),
            $this->clock,
            3600,
        );
        $this->authenticator = new Rs256WorkloadAuthenticator(
            $this->directory,
            self::$issuer,
            new ScriptedRevocation(),
            new InMemoryReplayGuard(),
        );
    }

    public function testVerifierRejectsASignedProofLongerThanTheMaximumLifetime(): void
    {
        $membership = $this->enroll(self::$nodeA, new NetworkId('acme'), new ServiceId('payment'), new InstanceId('payment-1'));
        $accepted = WorkloadProof::sign(
            self::$nodeA->privateKey(),
            $membership->credential,
            'mesh://acme/call',
            new ServiceId('ledger'),
            $this->clock->now(),
            WorkloadProof::MAX_LIFETIME_SECONDS,
            bin2hex(random_bytes(16)),
            null,
        );
        $context = $this->context($membership->credential->networkId, new ServiceId('ledger'));
        self::assertSame(
            $membership->credential->credentialId->value,
            $this->authenticator->authenticate($accepted, $context)->credentialId->value,
        );

        $oversized = $this->handSigned($membership->credential, self::$nodeA, WorkloadProof::MAX_LIFETIME_SECONDS + 1);
        $this->expectException(AuthenticationFailed::class);
        $this->expectExceptionMessage('lifetime exceeds the maximum');
        $this->authenticator->authenticate($oversized, $context);
    }

    public function testIdenticalNoncesDoNotCollideAcrossCredentialsOrNetworks(): void
    {
        $acme = $this->enroll(self::$nodeA, new NetworkId('acme'), new ServiceId('payment'), new InstanceId('payment-1'));
        $other = $this->enroll(self::$nodeB, new NetworkId('other'), new ServiceId('ledger'), new InstanceId('ledger-1'));
        $nonce = bin2hex(random_bytes(16));
        $guard = new RecordingReplayGuard();
        $authenticator = new Rs256WorkloadAuthenticator($this->directory, self::$issuer, new ScriptedRevocation(), $guard);
        $proofA = WorkloadProof::sign(
            self::$nodeA->privateKey(),
            $acme->credential,
            'mesh://acme/call',
            new ServiceId('ledger'),
            $this->clock->now(),
            60,
            $nonce,
            null,
        );
        $proofB = WorkloadProof::sign(
            self::$nodeB->privateKey(),
            $other->credential,
            'mesh://acme/call',
            new ServiceId('payment'),
            $this->clock->now(),
            60,
            $nonce,
            null,
        );

        $authenticator->authenticate($proofA, $this->context(new NetworkId('acme'), new ServiceId('ledger')));
        $authenticator->authenticate($proofB, $this->context(new NetworkId('other'), new ServiceId('payment')));

        $idA = WorkloadReplay::id('acme', $acme->credential->credentialId->value, $nonce);
        $idB = WorkloadReplay::id('other', $other->credential->credentialId->value, $nonce);
        self::assertSame([$idA, $idB], $guard->accepted);
        self::assertNotSame($nonce, $idA);
        self::assertNotSame($idA, $idB);
        self::assertNotSame(
            WorkloadReplay::id('acme', $acme->credential->credentialId->value, $nonce),
            WorkloadReplay::id('other', $acme->credential->credentialId->value, $nonce),
        );
        self::assertNotSame(
            WorkloadReplay::id('acme', $acme->credential->credentialId->value, $nonce),
            WorkloadReplay::id('acme', $other->credential->credentialId->value, $nonce),
        );

        $this->expectException(AuthenticationFailed::class);
        $this->expectExceptionMessage('already accepted');
        $authenticator->authenticate($proofA, $this->context(new NetworkId('acme'), new ServiceId('ledger')));
    }

    public function testDotAndDotDotPathSegmentsAreRejected(): void
    {
        foreach (['/.', '/..', '/payment/.', '/payment/..', '/payment/../invoice', '/payment/./invoice'] as $path) {
            try {
                RequestBinding::encode('POST', 'ledger', $path, [], 'body');
                self::fail($path . ' was accepted.');
            } catch (\InvalidArgumentException $exception) {
                self::assertStringContainsString('not canonical', $exception->getMessage());
            }
        }

        self::assertStringStartsWith('v1|', RequestBinding::encode('POST', 'ledger', '/payment/invoice', [], 'body'));
        self::assertStringStartsWith('v1|', RequestBinding::encode('POST', 'ledger', '/.hidden', [], 'body'));
        self::assertStringStartsWith('v1|', RequestBinding::encode('POST', 'ledger', '/', [], ''));
    }

    private function enroll(RsaKeyPair $node, NetworkId $network, ServiceId $service, InstanceId $instance): EnrollmentResult
    {
        $keyId = MemberKeyId::fromPublicPem($node->publicPem());
        $challenge = $this->enrollment->issueChallenge($network, $service, $instance, $keyId);
        $proof = (new Rs256Signer($keyId, $node->privateKey()))->sign($challenge, $keyId);

        return $this->enrollment->enroll(new EnrollmentRequest(
            $network,
            $service,
            $instance,
            $keyId,
            new PublicMaterial($node->publicPem()),
            $challenge,
        ), $proof);
    }

    private function handSigned(MembershipCredential $credential, RsaKeyPair $node, int $lifetime): UnverifiedMaterial
    {
        $iat = $this->clock->now()->instant->getTimestamp();
        $claims = [
            'aud' => 'mesh://acme/call',
            'dst' => 'ledger',
            'exp' => $iat + $lifetime,
            'iat' => $iat,
            'ins' => $credential->instanceId->value,
            'jti' => bin2hex(random_bytes(16)),
            'net' => $credential->networkId->value,
            'sub' => $credential->credentialId->value,
            'svc' => $credential->serviceId->value,
        ];
        $headerJson = json_encode(
            ['alg' => 'RS256', 'kid' => $credential->publicKeyId->value],
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES
        );
        $payloadJson = json_encode($claims, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        $header = Base64Url::encode($headerJson);
        $payload = Base64Url::encode($payloadJson);
        $signingInput = $header . '.' . $payload;
        $signature = Base64Url::encode($node->privateKey()->signSha256($signingInput));

        return new UnverifiedMaterial(WorkloadProof::SCHEME, $signingInput . '.' . $signature);
    }

    private function context(NetworkId $network, ServiceId $destination): WorkloadAuthenticationContext
    {
        return new WorkloadAuthenticationContext($network, 'mesh://acme/call', $destination, $this->clock->now(), null);
    }
}

final class RecordingReplayGuard implements ReplayGuard
{
    /** @var list<string> */
    public array $accepted = [];

    public function accept(string $nonce, UtcTimestamp $seenAt): void
    {
        if (in_array($nonce, $this->accepted, true)) {
            throw new ReplayRejectedException('Replay nonce was already accepted.');
        }
        $this->accepted[] = $nonce;
    }
}

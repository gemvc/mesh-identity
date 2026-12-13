<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Tests\Unit;

use Gemvc\Mesh\Contracts\Exception\AuthenticationFailed;
use Gemvc\Mesh\Contracts\Exception\MembershipRejected;
use Gemvc\Mesh\Contracts\Exception\ReplayRejectedException;
use Gemvc\Mesh\Contracts\Identity\CredentialId;
use Gemvc\Mesh\Contracts\Identity\EnrollmentRequest;
use Gemvc\Mesh\Contracts\Identity\EnrollmentResult;
use Gemvc\Mesh\Contracts\Identity\InstanceId;
use Gemvc\Mesh\Contracts\Identity\KeyId;
use Gemvc\Mesh\Contracts\Identity\MembershipCredential;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Identity\RenewalRequest;
use Gemvc\Mesh\Contracts\Identity\ServiceId;
use Gemvc\Mesh\Contracts\Identity\TrustAnchor;
use Gemvc\Mesh\Contracts\Node\NodeCapability;
use Gemvc\Mesh\Contracts\Security\MembershipState;
use Gemvc\Mesh\Contracts\Security\RevocationObservationKind;
use Gemvc\Mesh\Contracts\Security\Signature;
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
use Gemvc\Mesh\Identity\Membership\CanonicalMembership;
use Gemvc\Mesh\Identity\Membership\MembershipAssessor;
use Gemvc\Mesh\Identity\Replay\InMemoryReplayGuard;
use Gemvc\Mesh\Identity\Tests\Support\ConfigurableAuthorizer;
use Gemvc\Mesh\Identity\Tests\Support\FixedClock;
use Gemvc\Mesh\Identity\Tests\Support\ScriptedRevocation;
use Gemvc\Mesh\Identity\Trust\Rs256TrustAnchors;
use Gemvc\Mesh\Identity\Workload\RequestBinding;
use Gemvc\Mesh\Identity\Workload\Rs256WorkloadAuthenticator;
use Gemvc\Mesh\Identity\Workload\WorkloadProof;
use PHPUnit\Framework\TestCase;

final class EnrollmentWorkloadTest extends TestCase
{
    private static RsaKeyPair $authority;

    private static RsaKeyPair $nodeA;

    private static RsaKeyPair $nodeB;

    private static KeyId $issuerId;

    private static TrustAnchor $issuer;

    private FixedClock $clock;

    private ConfigurableAuthorizer $authorizer;

    private ScriptedRevocation $revocations;

    private InMemoryMembershipDirectory $directory;

    private Rs256Enrollment $enrollment;

    private Rs256WorkloadAuthenticator $authenticator;

    private NetworkId $network;

    private ServiceId $payment;

    private ServiceId $ledger;

    private InstanceId $paymentInstance;

    private InstanceId $ledgerInstance;

    public static function setUpBeforeClass(): void
    {
        self::$authority = RsaKeyPair::generate();
        self::$nodeA = RsaKeyPair::generate();
        self::$nodeB = RsaKeyPair::generate();
        self::$issuerId = new KeyId('issuer-2026');
        self::$issuer = Rs256TrustAnchors::create(self::$issuerId, self::$authority->publicPem());
    }

    protected function setUp(): void
    {
        $this->clock = new FixedClock(UtcTimestamp::parse('2026-06-01T00:00:00Z'));
        $this->authorizer = new ConfigurableAuthorizer();
        $this->revocations = new ScriptedRevocation();
        $this->directory = new InMemoryMembershipDirectory(self::$issuer);
        $this->enrollment = new Rs256Enrollment(
            self::$authority->privateKey(),
            self::$issuer,
            $this->authorizer,
            new InMemoryChallengeStore(new InMemoryReplayGuard(), 600),
            $this->directory,
            $this->revocations,
            $this->clock,
            3600,
        );
        $this->authenticator = new Rs256WorkloadAuthenticator(
            $this->directory,
            self::$issuer,
            $this->revocations,
            new InMemoryReplayGuard(),
        );
        $this->network = new NetworkId('acme');
        $this->payment = new ServiceId('payment');
        $this->ledger = new ServiceId('ledger');
        $this->paymentInstance = new InstanceId('payment-1');
        $this->ledgerInstance = new InstanceId('ledger-1');
    }

    public function testEnrollmentIssuesASignedMembershipForAnIndependentMemberKey(): void
    {
        $result = $this->enroll(self::$nodeA, $this->payment, $this->paymentInstance);
        $assessment = (new MembershipAssessor())->assess(
            $result->document,
            self::$issuer,
            $this->network,
            $this->clock->now(),
            $this->revocations->observe($result->credential, $this->clock->now())->observation,
        );

        self::assertNotSame(self::$authority->publicPem(), self::$nodeA->publicPem());
        self::assertNotSame(self::$issuerId->value, $result->credential->publicKeyId->value);
        self::assertSame(self::$issuerId->value, $result->credential->issuerKeyId->value);
        self::assertSame(CanonicalMembership::encode($result->credential), $result->document->payloadJson);
        self::assertStringNotContainsString('PRIVATE KEY', $result->document->payloadJson);
        self::assertSame(MembershipState::Active, $assessment->state);
        self::assertTrue($result->credential->authorizes(NodeCapability::Business));
        self::assertFalse($result->credential->authorizes(NodeCapability::Registry));
        self::assertLessThanOrEqual(256, strlen($this->issuedChallengeLengthProbe()));
    }

    public function testSelfGeneratedKeyDoesNotGrantMembership(): void
    {
        $this->authorizer->allowEnroll = false;
        $this->expectException(MembershipRejected::class);
        $this->expectExceptionMessage('Enrollment is not authorized.');
        $this->enroll(self::$nodeA, $this->payment, $this->paymentInstance);
    }

    public function testCallerSuppliedKeyIdIsRejected(): void
    {
        $keyId = MemberKeyId::fromPublicPem(self::$nodeA->publicPem());
        $challenge = $this->enrollment->issueChallenge($this->network, $this->payment, $this->paymentInstance, $keyId);
        $claimed = new KeyId('member-2026');
        $this->expectException(MembershipRejected::class);
        $this->expectExceptionMessage('fingerprint');
        $this->enrollment->enroll($this->request($challenge, $claimed, self::$nodeA->publicPem()), $this->prove(self::$nodeA, $claimed, $challenge));
    }

    public function testWrongMemberKeyIsRejected(): void
    {
        $keyId = MemberKeyId::fromPublicPem(self::$nodeA->publicPem());
        $challenge = $this->enrollment->issueChallenge($this->network, $this->payment, $this->paymentInstance, $keyId);
        $this->expectException(MembershipRejected::class);
        $this->expectExceptionMessage('Proof of possession is not valid.');
        $this->enrollment->enroll($this->request($challenge, $keyId, self::$nodeA->publicPem()), $this->prove(self::$nodeB, $keyId, $challenge));
    }

    public function testChallengeIsBoundToNetworkServiceAndInstance(): void
    {
        $keyId = MemberKeyId::fromPublicPem(self::$nodeA->publicPem());
        $challenge = $this->enrollment->issueChallenge($this->network, $this->payment, $this->paymentInstance, $keyId);
        $proof = $this->prove(self::$nodeA, $keyId, $challenge);
        $wrong = new EnrollmentRequest(
            new NetworkId('other'),
            $this->payment,
            $this->paymentInstance,
            $keyId,
            new PublicMaterial(self::$nodeA->publicPem()),
            $challenge,
        );
        $this->expectException(MembershipRejected::class);
        $this->expectExceptionMessage('does not match');
        $this->enrollment->enroll($wrong, $proof);
    }

    public function testExpiredAndReplayedChallengesAreRejected(): void
    {
        $keyId = MemberKeyId::fromPublicPem(self::$nodeA->publicPem());
        $expired = $this->enrollment->issueChallenge($this->network, $this->payment, $this->paymentInstance, $keyId);
        $this->clock->set($this->plus($this->clock->now(), 600));
        try {
            $this->enrollment->enroll($this->request($expired, $keyId, self::$nodeA->publicPem()), $this->prove(self::$nodeA, $keyId, $expired));
            self::fail('Expired challenge was accepted.');
        } catch (MembershipRejected $exception) {
            self::assertStringContainsString('expired', $exception->getMessage());
        }

        $this->clock->set(UtcTimestamp::parse('2026-06-01T00:00:00Z'));
        $challenge = $this->enrollment->issueChallenge($this->network, $this->ledger, $this->ledgerInstance, $keyId);
        $proof = $this->prove(self::$nodeA, $keyId, $challenge);
        $request = $this->request($challenge, $keyId, self::$nodeA->publicPem(), $this->ledger, $this->ledgerInstance);
        $this->enrollment->enroll($request, $proof);
        $this->expectException(MembershipRejected::class);
        $this->expectExceptionMessage('already consumed');
        $this->enrollment->enroll($request, $proof);
    }

    public function testRenewalKeepsCapabilitiesAndRejectsInvalidMemberships(): void
    {
        $result = $this->enroll(self::$nodeA, $this->payment, $this->paymentInstance);
        $this->authorizer->grant = [NodeCapability::Business, NodeCapability::Registry];
        $renewed = $this->renew($result->credential, self::$nodeA);
        self::assertNotSame($result->credential->credentialId->value, $renewed->credential->credentialId->value);
        self::assertFalse($renewed->credential->authorizes(NodeCapability::Registry));
        self::assertSame(CanonicalMembership::encode($renewed->credential), $renewed->document->payloadJson);
        self::assertSame(MembershipState::Active, (new MembershipAssessor())->assess(
            $renewed->document,
            self::$issuer,
            $this->network,
            $this->clock->now(),
            $this->revocations->observe($renewed->credential, $this->clock->now())->observation,
        )->state);
    }

    public function testExpiredRevokedUnknownAndReplayedRenewalsAreRejected(): void
    {
        $result = $this->enroll(self::$nodeA, $this->payment, $this->paymentInstance);
        $start = $this->clock->now();
        $this->clock->set($this->plus($start, 3500));
        $challenge = $this->enrollment->issueRenewalChallenge($result->credential->credentialId);
        $this->clock->set($this->plus($start, 3600));
        try {
            $this->renewWith($result->credential, self::$nodeA, $challenge);
            self::fail('Expired membership was renewed.');
        } catch (MembershipRejected $exception) {
            self::assertStringContainsString('expired', $exception->getMessage());
        }

        $this->clock->set($start);
        $this->revocations->kind = RevocationObservationKind::Effective;
        try {
            $this->renew($result->credential, self::$nodeA);
            self::fail('Revoked membership was renewed.');
        } catch (MembershipRejected $exception) {
            self::assertStringContainsString('revoked', $exception->getMessage());
        }
        $this->revocations->kind = RevocationObservationKind::Absent;

        try {
            $this->enrollment->renew(
                new RenewalRequest(new CredentialId(bin2hex(random_bytes(16))), $this->plus($start, 60), '{}'),
                $this->prove(self::$nodeA, MemberKeyId::fromPublicPem(self::$nodeA->publicPem()), '{}'),
            );
            self::fail('Unknown credential was renewed.');
        } catch (MembershipRejected $exception) {
            self::assertStringContainsString('unknown', $exception->getMessage());
        }

        $staleChallenge = $this->enrollment->issueRenewalChallenge($result->credential->credentialId);
        $this->clock->set($this->plus($start, 600));
        try {
            $this->renewWith($result->credential, self::$nodeA, $staleChallenge);
            self::fail('Expired renewal challenge was accepted.');
        } catch (MembershipRejected $exception) {
            self::assertStringContainsString('expired', $exception->getMessage());
        }
        $this->clock->set($start);

        $fresh = $this->enrollment->issueRenewalChallenge($result->credential->credentialId);
        try {
            $this->renewWith($result->credential, self::$nodeB, $fresh);
            self::fail('Wrong member key renewed the membership.');
        } catch (MembershipRejected $exception) {
            self::assertStringContainsString('Proof of possession', $exception->getMessage());
        }

        $again = $this->enrollment->issueRenewalChallenge($result->credential->credentialId);
        $this->renewWith($result->credential, self::$nodeA, $again);
        $this->expectException(MembershipRejected::class);
        $this->expectExceptionMessage('already consumed');
        $this->renewWith($result->credential, self::$nodeA, $again);
    }

    public function testStaleAndCrossNetworkRevocationFailClosed(): void
    {
        $result = $this->enroll(self::$nodeA, $this->payment, $this->paymentInstance);
        $this->revocations->kind = RevocationObservationKind::Stale;
        try {
            $this->renew($result->credential, self::$nodeA);
            self::fail('Stale revocation allowed renewal.');
        } catch (MembershipRejected $exception) {
            self::assertStringContainsString('stale_revocation', $exception->getMessage());
        }
        $this->revocations->kind = RevocationObservationKind::Absent;
        $this->revocations->networkOverride = new NetworkId('other');
        $this->expectException(MembershipRejected::class);
        $this->expectExceptionMessage('not scoped');
        $this->renew($result->credential, self::$nodeA);
    }

    public function testTwoNodesAuthenticateRenewAndRejectBadProofs(): void
    {
        $nodeA = $this->enroll(self::$nodeA, $this->payment, $this->paymentInstance);
        $nodeB = $this->enroll(self::$nodeB, $this->ledger, $this->ledgerInstance);
        $binding = RequestBinding::encode('POST', 'ledger', '/pay', ['order' => '1'], '{"amount":"10"}');
        $proof = $this->workload($nodeA->credential, self::$nodeA, $this->ledger, $binding, 60);
        $context = $this->context($this->ledger, $binding);
        $verified = $this->authenticator->authenticate($proof, $context);
        self::assertSame($nodeA->credential->credentialId->value, $verified->credentialId->value);
        self::assertSame('payment', $verified->serviceId->value);
        self::assertSame('payment-1', $verified->instanceId->value);

        $back = $this->workload($nodeB->credential, self::$nodeB, $this->payment, RequestBinding::encode('POST', 'payment', '/ack', [], 'ok'), 60);
        $seen = $this->authenticator->authenticate($back, $this->context($this->payment, RequestBinding::encode('POST', 'payment', '/ack', [], 'ok')));
        self::assertSame($nodeB->credential->credentialId->value, $seen->credentialId->value);

        try {
            $this->authenticator->authenticate($proof, $context);
            self::fail('Replayed workload proof was accepted.');
        } catch (AuthenticationFailed $exception) {
            self::assertStringContainsString('already accepted', $exception->getMessage());
        }

        $changed = RequestBinding::encode('POST', 'ledger', '/pay', ['order' => '1'], '{"amount":"11"}');
        try {
            $this->authenticator->authenticate(
                $this->workload($nodeA->credential, self::$nodeA, $this->ledger, $binding, 60),
                $this->context($this->ledger, $changed),
            );
            self::fail('Modified request binding was accepted.');
        } catch (AuthenticationFailed $exception) {
            self::assertStringContainsString('binding', $exception->getMessage());
        }

        try {
            $this->authenticator->authenticate(
                $this->workload($nodeA->credential, self::$nodeA, $this->ledger, $binding, 60),
                new WorkloadAuthenticationContext(new NetworkId('other'), 'mesh://acme/call', $this->ledger, $this->clock->now(), $binding),
            );
            self::fail('Wrong network was accepted.');
        } catch (AuthenticationFailed $exception) {
            self::assertStringContainsString('not trusted', $exception->getMessage());
        }

        try {
            $this->authenticator->authenticate(
                $this->workload($nodeA->credential, self::$nodeA, $this->ledger, $binding, 30),
                $this->context($this->payment, $binding),
            );
            self::fail('Wrong destination was accepted.');
        } catch (AuthenticationFailed $exception) {
            self::assertStringContainsString('destination', $exception->getMessage());
        }

        $short = $this->workload($nodeA->credential, self::$nodeA, $this->ledger, $binding, 30);
        $this->clock->set($this->plus($this->clock->now(), 30));
        try {
            $this->authenticator->authenticate($short, $this->context($this->ledger, $binding));
            self::fail('Expired workload proof was accepted.');
        } catch (AuthenticationFailed $exception) {
            self::assertStringContainsString('expired', $exception->getMessage());
        }
        $this->clock->set(UtcTimestamp::parse('2026-06-01T00:00:00Z'));

        $renewed = $this->renew($nodeA->credential, self::$nodeA);
        self::assertFalse($renewed->credential->authorizes(NodeCapability::Registry));
        $this->revocations->kind = RevocationObservationKind::Effective;
        try {
            $this->authenticator->authenticate(
                $this->workload($renewed->credential, self::$nodeA, $this->ledger, $binding, 60),
                $this->context($this->ledger, $binding),
            );
            self::fail('Revoked membership authenticated.');
        } catch (AuthenticationFailed $exception) {
            self::assertStringContainsString('not active', $exception->getMessage());
        }
    }

    public function testOpenSslVerifiesTheWorkloadSigningInput(): void
    {
        $result = $this->enroll(self::$nodeA, $this->payment, $this->paymentInstance);
        $proof = $this->workload($result->credential, self::$nodeA, $this->ledger, null, 60);
        $parts = explode('.', $proof->material);
        $directory = sys_get_temp_dir() . '/mesh-identity-' . bin2hex(random_bytes(8));
        mkdir($directory);
        try {
            file_put_contents($directory . '/pub.pem', self::$nodeA->publicPem());
            file_put_contents($directory . '/input.txt', $parts[0] . '.' . $parts[1]);
            file_put_contents($directory . '/sig.bin', Base64Url::decode($parts[2]));
            $output = [];
            $code = 0;
            exec(
                'openssl dgst -sha256 -verify ' . escapeshellarg($directory . '/pub.pem')
                . ' -signature ' . escapeshellarg($directory . '/sig.bin')
                . ' ' . escapeshellarg($directory . '/input.txt') . ' 2>&1',
                $output,
                $code,
            );
            self::assertSame(0, $code, implode("\n", $output));
            self::assertFileDoesNotExist($directory . '/priv.pem');
        } finally {
            foreach (['pub.pem', 'input.txt', 'sig.bin'] as $name) {
                $path = $directory . '/' . $name;
                if (is_file($path)) {
                    unlink($path);
                }
            }
            rmdir($directory);
        }
    }

    public function testInMemoryReplayDoesNotSpanGuards(): void
    {
        $now = $this->clock->now();
        $first = new InMemoryReplayGuard();
        $second = new InMemoryReplayGuard();
        $first->accept('nonce-0123456789abcd', $now);
        $second->accept('nonce-0123456789abcd', $now);
        $this->expectException(ReplayRejectedException::class);
        $first->accept('nonce-0123456789abcd', $now);
    }

    public function testEnrollmentChallengePurposeCannotBeReusedForRenewal(): void
    {
        $result = $this->enroll(self::$nodeA, $this->payment, $this->paymentInstance);
        $keyId = MemberKeyId::fromPublicPem(self::$nodeA->publicPem());
        $challenge = $this->enrollment->issueChallenge($this->network, $this->payment, $this->paymentInstance, $keyId);
        $this->expectException(MembershipRejected::class);
        $this->expectExceptionMessage('does not match');
        $this->renewWith($result->credential, self::$nodeA, $challenge);
    }

    private function enroll(RsaKeyPair $node, ServiceId $service, InstanceId $instance): EnrollmentResult
    {
        $keyId = MemberKeyId::fromPublicPem($node->publicPem());
        $challenge = $this->enrollment->issueChallenge($this->network, $service, $instance, $keyId);

        return $this->enrollment->enroll(
            $this->request($challenge, $keyId, $node->publicPem(), $service, $instance),
            $this->prove($node, $keyId, $challenge),
        );
    }

    private function renew(MembershipCredential $credential, RsaKeyPair $node): EnrollmentResult
    {
        return $this->renewWith($credential, $node, $this->enrollment->issueRenewalChallenge($credential->credentialId));
    }

    private function renewWith(MembershipCredential $credential, RsaKeyPair $node, string $challenge): EnrollmentResult
    {
        $keyId = new KeyId($credential->publicKeyId->value);

        return $this->enrollment->renew(
            new RenewalRequest($credential->credentialId, $this->plus($this->clock->now(), 1200), $challenge),
            $this->prove($node, $keyId, $challenge),
        );
    }

    private function request(
        string $challenge,
        KeyId $keyId,
        string $publicPem,
        ?ServiceId $service = null,
        ?InstanceId $instance = null,
    ): EnrollmentRequest {
        return new EnrollmentRequest(
            $this->network,
            $service ?? $this->payment,
            $instance ?? $this->paymentInstance,
            $keyId,
            new PublicMaterial($publicPem),
            $challenge,
        );
    }

    private function prove(RsaKeyPair $node, KeyId $keyId, string $payload): Signature
    {
        return (new Rs256Signer($keyId, $node->privateKey()))->sign($payload, $keyId);
    }

    private function workload(
        MembershipCredential $credential,
        RsaKeyPair $node,
        ServiceId $destination,
        ?string $binding,
        int $ttl,
    ): UnverifiedMaterial {
        return WorkloadProof::sign(
            $node->privateKey(),
            $credential,
            'mesh://acme/call',
            $destination,
            $this->clock->now(),
            $ttl,
            bin2hex(random_bytes(16)),
            $binding,
        );
    }

    private function context(ServiceId $destination, ?string $binding): WorkloadAuthenticationContext
    {
        return new WorkloadAuthenticationContext($this->network, 'mesh://acme/call', $destination, $this->clock->now(), $binding);
    }

    private function plus(UtcTimestamp $time, int $seconds): UtcTimestamp
    {
        return UtcTimestamp::parse(
            $time->instant->setTimestamp($time->instant->getTimestamp() + $seconds)->format('Y-m-d\TH:i:s\Z')
        );
    }

    private function issuedChallengeLengthProbe(): string
    {
        return $this->enrollment->issueChallenge(
            $this->network,
            $this->payment,
            $this->paymentInstance,
            MemberKeyId::fromPublicPem(self::$nodeA->publicPem()),
        );
    }
}

<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Tests\Unit;

use Gemvc\Mesh\Contracts\Delegation\DelegationAuthorityPolicy;
use Gemvc\Mesh\Contracts\Delegation\DelegationBinding;
use Gemvc\Mesh\Contracts\Delegation\DelegationVerificationContext;
use Gemvc\Mesh\Contracts\Delegation\DelegatorGrant;
use Gemvc\Mesh\Contracts\Delegation\DelegatorGrantRevoke;
use Gemvc\Mesh\Contracts\Delegation\GrantId;
use Gemvc\Mesh\Contracts\Delegation\GrantRevocationObservationKind;
use Gemvc\Mesh\Contracts\Delegation\RolePermissionMap;
use Gemvc\Mesh\Contracts\Delegation\TenantRestriction;
use Gemvc\Mesh\Contracts\Delegation\UserDelegationClaims;
use Gemvc\Mesh\Contracts\Delegation\UserDelegationStatement;
use Gemvc\Mesh\Contracts\Exception\AuthenticationFailed;
use Gemvc\Mesh\Contracts\Exception\AuthorizationDenied;
use Gemvc\Mesh\Contracts\Identity\EnrollmentRequest;
use Gemvc\Mesh\Contracts\Identity\EnrollmentResult;
use Gemvc\Mesh\Contracts\Identity\InstanceId;
use Gemvc\Mesh\Contracts\Identity\KeyId;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Identity\ServiceId;
use Gemvc\Mesh\Contracts\Identity\TrustAnchor;
use Gemvc\Mesh\Contracts\Security\RevocationObservationKind;
use Gemvc\Mesh\Contracts\Security\SignedDocument;
use Gemvc\Mesh\Contracts\Security\UnverifiedMaterial;
use Gemvc\Mesh\Contracts\Security\VerifiedUserContext;
use Gemvc\Mesh\Contracts\Security\VerifiedWorkloadContext;
use Gemvc\Mesh\Contracts\Support\PublicMaterial;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;
use Gemvc\Mesh\Identity\Crypto\Base64Url;
use Gemvc\Mesh\Identity\Crypto\RsaKeyPair;
use Gemvc\Mesh\Identity\Crypto\Rs256;
use Gemvc\Mesh\Identity\Delegation\CanonicalGrantRevocationSet;
use Gemvc\Mesh\Identity\Delegation\FileGrantRevocationCheckpoint;
use Gemvc\Mesh\Identity\Delegation\Rs256DelegatedAuthentication;
use Gemvc\Mesh\Identity\Delegation\Rs256DelegatorGrantAuthority;
use Gemvc\Mesh\Identity\Delegation\Rs256DelegatorGrantVerifier;
use Gemvc\Mesh\Identity\Delegation\Rs256GrantRevocationDirectory;
use Gemvc\Mesh\Identity\Delegation\Rs256UserDelegationIssuer;
use Gemvc\Mesh\Identity\Delegation\Rs256UserDelegationVerifier;
use Gemvc\Mesh\Identity\Enrollment\InMemoryChallengeStore;
use Gemvc\Mesh\Identity\Enrollment\InMemoryMembershipDirectory;
use Gemvc\Mesh\Identity\Enrollment\MemberKeyId;
use Gemvc\Mesh\Identity\Enrollment\Rs256Enrollment;
use Gemvc\Mesh\Identity\Jws\Rs256Signer;
use Gemvc\Mesh\Identity\Replay\InMemoryReplayGuard;
use Gemvc\Mesh\Identity\Tests\Support\ConfigurableAuthorizer;
use Gemvc\Mesh\Identity\Tests\Support\FixedClock;
use Gemvc\Mesh\Identity\Tests\Support\ScriptedGrantRevocation;
use Gemvc\Mesh\Identity\Tests\Support\ScriptedRevocation;
use Gemvc\Mesh\Identity\Trust\Rs256TrustAnchors;
use PHPUnit\Framework\TestCase;

final class DelegationIdentityTest extends TestCase
{
    private static RsaKeyPair $authority;

    private static RsaKeyPair $otherAuthority;

    private static RsaKeyPair $aggregatorNode;

    private static RsaKeyPair $paymentNode;

    private static RsaKeyPair $rotatedNode;

    private static KeyId $issuerId;

    private static TrustAnchor $issuer;

    private static TrustAnchor $otherIssuer;

    private FixedClock $clock;

    private ConfigurableAuthorizer $authorizer;

    private ScriptedRevocation $membershipRevocations;

    private ScriptedGrantRevocation $grantRevocations;

    private InMemoryMembershipDirectory $directory;

    private Rs256Enrollment $enrollment;

    private Rs256DelegatorGrantAuthority $grantAuthority;

    private Rs256DelegatorGrantVerifier $grantVerifier;

    private Rs256UserDelegationVerifier $statementVerifier;

    private NetworkId $network;

    private ServiceId $aggregator;

    private ServiceId $payment;

    private ServiceId $sales;

    private InstanceId $aggregatorInstance;

    private InstanceId $paymentInstance;

    public static function setUpBeforeClass(): void
    {
        self::$authority = RsaKeyPair::generate();
        self::$otherAuthority = RsaKeyPair::generate();
        self::$aggregatorNode = RsaKeyPair::generate();
        self::$paymentNode = RsaKeyPair::generate();
        self::$rotatedNode = RsaKeyPair::generate();
        self::$issuerId = new KeyId('issuer-2026');
        self::$issuer = Rs256TrustAnchors::create(self::$issuerId, self::$authority->publicPem());
        self::$otherIssuer = Rs256TrustAnchors::create(new KeyId('issuer-other'), self::$otherAuthority->publicPem());
    }

    protected function setUp(): void
    {
        $this->clock = new FixedClock(UtcTimestamp::parse('2026-12-13T22:00:00Z'));
        $this->authorizer = new ConfigurableAuthorizer();
        $this->membershipRevocations = new ScriptedRevocation();
        $this->grantRevocations = new ScriptedGrantRevocation();
        $this->directory = new InMemoryMembershipDirectory(self::$issuer);
        $this->enrollment = new Rs256Enrollment(
            self::$authority->privateKey(),
            self::$issuer,
            $this->authorizer,
            new InMemoryChallengeStore(new InMemoryReplayGuard(), 600),
            $this->directory,
            $this->membershipRevocations,
            $this->clock,
            3600,
        );
        $this->grantAuthority = new Rs256DelegatorGrantAuthority(self::$authority->privateKey(), self::$issuer);
        $this->grantVerifier = new Rs256DelegatorGrantVerifier(
            $this->directory,
            $this->membershipRevocations,
            $this->grantRevocations,
            self::$issuer,
        );
        $this->statementVerifier = new Rs256UserDelegationVerifier($this->directory, new InMemoryReplayGuard());
        $this->network = new NetworkId('acme');
        $this->aggregator = new ServiceId('aggregator');
        $this->payment = new ServiceId('payment');
        $this->sales = new ServiceId('sales');
        $this->aggregatorInstance = new InstanceId('aggregator-01');
        $this->paymentInstance = new InstanceId('payment-1');
    }

    public function testGrantIssuanceVerificationDelegationAndDestinationSucceed(): void
    {
        $agg = $this->enrollAggregator();
        $signedGrant = $this->signedGrant($agg);
        $actor = $this->actor($agg);
        $grant = $this->grantVerifier->verify($signedGrant, self::$issuer, $actor, $this->clock->now());
        $statement = $this->issue($agg, $grant);
        $verified = $this->destination()->verify($signedGrant, $statement, $actor, $this->expected());

        self::assertSame('42', $verified->user()->userId);
        self::assertSame('https://auth.example', $verified->user()->issuer);
        self::assertSame(['clerk'], $verified->user()->roles);
        self::assertSame(['order.create'], $verified->permissions);
        self::assertSame($agg->credential->credentialId->value, $verified->workload()->credentialId->value);
        self::assertNull($verified->tenant);
        self::assertStringStartsWith('v2|http|', DelegationBinding::profileW($this->httpFields()));
        self::assertStringStartsWith(
            'v2|http-delegation|',
            DelegationBinding::profileD($this->httpFields(), $grant->canonicalJson(), $this->statementPayload($statement)),
        );
    }

    public function testForgedGrantSignatureIsRejected(): void
    {
        $agg = $this->enrollAggregator();
        $grant = $this->grantFor($agg);
        $payload = $grant->canonicalJson();
        $memberSigner = new Rs256Signer($grant->subjectPublicKeyId, self::$aggregatorNode->privateKey());
        $forged = new SignedDocument($payload, $memberSigner->sign($payload, $grant->subjectPublicKeyId), 1);
        $this->expectException(AuthenticationFailed::class);
        $this->grantVerifier->verify($forged, self::$issuer, $this->actor($agg), $this->clock->now());
    }

    public function testUnauthorizedGrantIssuerIsRejected(): void
    {
        $agg = $this->enrollAggregator();
        $grant = $this->grantFor($agg, issuer: self::$otherIssuer->keyId->value);
        $otherAuthority = new Rs256DelegatorGrantAuthority(self::$otherAuthority->privateKey(), self::$otherIssuer);
        $signed = $otherAuthority->signGrant($grant);
        $this->expectException(AuthenticationFailed::class);
        $this->grantVerifier->verify($signed, self::$issuer, $this->actor($agg), $this->clock->now());
    }

    public function testOrdinaryWorkloadCannotIssueAcceptedDelegation(): void
    {
        $agg = $this->enrollAggregator();
        $payment = $this->enroll(self::$paymentNode, $this->payment, $this->paymentInstance);
        $grant = $this->grantVerifier->verify(
            $this->signedGrant($agg),
            self::$issuer,
            $this->actor($agg),
            $this->clock->now(),
        );
        $issuer = new Rs256UserDelegationIssuer(
            self::$paymentNode->privateKey(),
            self::$paymentNode->publicPem(),
            $this->directory,
            $this->clock,
            new DelegationAuthorityPolicy(),
        );
        $this->expectException(AuthorizationDenied::class);
        $issuer->issue(
            $grant,
            $this->user(),
            $this->actor($payment),
            $this->roles(),
            'sales',
            'Sales',
            'createOrder',
            DelegationBinding::profileW($this->httpFields()),
            60,
            $this->clock->now()->instant->getTimestamp() + 600,
            null,
            ['order.create'],
        );
    }

    public function testWrongMemberKeyIsRejected(): void
    {
        $agg = $this->enrollAggregator();
        $grant = $this->grantVerifier->verify($this->signedGrant($agg), self::$issuer, $this->actor($agg), $this->clock->now());
        $claims = $this->claimsFrom($agg, $grant);
        $wrong = $this->signClaims($claims, self::$paymentNode, MemberKeyId::fromPublicPem(self::$paymentNode->publicPem()));
        $this->expectException(AuthenticationFailed::class);
        $this->statementVerifier->verify($wrong, $grant, $this->actor($agg), $this->expected());
    }

    public function testWrongMembershipCredentialIsRejected(): void
    {
        $agg = $this->enrollAggregator();
        $payment = $this->enroll(self::$paymentNode, $this->payment, $this->paymentInstance);
        $grant = $this->grantFor($agg);
        $wrongSubject = new DelegatorGrant(
            $grant->grantId,
            1,
            $grant->networkId,
            $payment->credential->credentialId,
            $grant->subjectServiceId,
            $grant->subjectInstanceId,
            $grant->subjectPublicKeyId,
            $grant->issuerKeyId,
            $grant->trustedUserIssuers,
            $grant->maxPermissions,
            $grant->allowedDestinationServices,
            $grant->allowedOperations,
            $grant->tenant,
            $grant->maxTtlSeconds,
            $grant->maxHopLimit,
            $grant->notBefore,
            $grant->notAfter,
        );
        $signed = $this->grantAuthority->signGrant($wrongSubject);
        $this->expectException(AuthenticationFailed::class);
        $this->grantVerifier->verify($signed, self::$issuer, $this->actor($agg), $this->clock->now());
    }

    public function testModifiedUserSubjectWithoutValidSignatureIsRejected(): void
    {
        $agg = $this->enrollAggregator();
        $grant = $this->grantVerifier->verify($this->signedGrant($agg), self::$issuer, $this->actor($agg), $this->clock->now());
        $statement = $this->issue($agg, $grant);
        $tampered = $this->mutateStatement($statement, static function (array $claims): array {
            $claims['sub'] = '99';

            return $claims;
        });
        $this->expectException(AuthenticationFailed::class);
        $this->statementVerifier->verify($tampered, $grant, $this->actor($agg), $this->expected());
    }

    public function testModifiedPermissionClaimsWithoutValidSignatureAreRejected(): void
    {
        $agg = $this->enrollAggregator();
        $grant = $this->grantVerifier->verify($this->signedGrant($agg), self::$issuer, $this->actor($agg), $this->clock->now());
        $statement = $this->issue($agg, $grant);
        $tampered = $this->mutateStatement($statement, static function (array $claims): array {
            $claims['scp'] = ['order.cancel'];

            return $claims;
        });
        $this->expectException(AuthenticationFailed::class);
        $this->statementVerifier->verify($tampered, $grant, $this->actor($agg), $this->expected());
    }

    public function testUnauthorizedPermissionExpansionIsRejected(): void
    {
        $agg = $this->enrollAggregator();
        $grant = $this->grantVerifier->verify($this->signedGrant($agg), self::$issuer, $this->actor($agg), $this->clock->now());
        $issuer = new Rs256UserDelegationIssuer(
            self::$aggregatorNode->privateKey(),
            self::$aggregatorNode->publicPem(),
            $this->directory,
            $this->clock,
            new DelegationAuthorityPolicy(),
        );
        $this->expectException(AuthorizationDenied::class);
        $issuer->issue(
            $grant,
            $this->user(),
            $this->actor($agg),
            new RolePermissionMap(['clerk' => ['order.create', 'order.cancel']]),
            'sales',
            'Sales',
            'createOrder',
            DelegationBinding::profileW($this->httpFields()),
            60,
            $this->clock->now()->instant->getTimestamp() + 600,
            null,
            ['order.create', 'order.cancel'],
        );
    }

    public function testTenantSubstitutionIsRejected(): void
    {
        $agg = $this->enrollAggregator();
        $grant = $this->grantVerifier->verify($this->signedGrant($agg), self::$issuer, $this->actor($agg), $this->clock->now());
        $this->expectException(AuthorizationDenied::class);
        $this->issue($agg, $grant, tenant: 'other-tenant');
    }

    public function testUnauthorizedDestinationIsRejected(): void
    {
        $agg = $this->enrollAggregator();
        $grant = $this->grantVerifier->verify($this->signedGrant($agg), self::$issuer, $this->actor($agg), $this->clock->now());
        $this->expectException(AuthorizationDenied::class);
        $this->issue($agg, $grant, destination: 'payment');
    }

    public function testUnauthorizedOperationIsRejected(): void
    {
        $agg = $this->enrollAggregator();
        $grant = $this->grantVerifier->verify($this->signedGrant($agg), self::$issuer, $this->actor($agg), $this->clock->now());
        $this->expectException(AuthorizationDenied::class);
        $this->issue($agg, $grant, method: 'deleteOrder');
    }

    public function testCrossNetworkReuseIsRejected(): void
    {
        $agg = $this->enrollAggregator();
        $signedGrant = $this->signedGrant($agg);
        $grant = $this->grantVerifier->verify($signedGrant, self::$issuer, $this->actor($agg), $this->clock->now());
        $statement = $this->issue($agg, $grant);
        $expected = new DelegationVerificationContext(
            new NetworkId('othernet'),
            $this->sales,
            'Sales',
            'createOrder',
            DelegationBinding::profileW($this->httpFields()),
            $this->clock->now(),
        );
        $this->expectException(AuthenticationFailed::class);
        $this->destination()->verify($signedGrant, $statement, $this->actor($agg), $expected);
    }

    public function testModifiedBaseRequestBindingIsRejected(): void
    {
        $agg = $this->enrollAggregator();
        $grant = $this->grantVerifier->verify($this->signedGrant($agg), self::$issuer, $this->actor($agg), $this->clock->now());
        $statement = $this->issue($agg, $grant);
        $fields = $this->httpFields();
        $fields[0] = 'GET';
        $expected = new DelegationVerificationContext(
            $this->network,
            $this->sales,
            'Sales',
            'createOrder',
            DelegationBinding::profileW($fields),
            $this->clock->now(),
        );
        $this->expectException(AuthenticationFailed::class);
        $this->statementVerifier->verify($statement, $grant, $this->actor($agg), $expected);
    }

    public function testMatchingDigestDoesNotAcceptSubstitutedSignature(): void
    {
        $agg = $this->enrollAggregator();
        $grant = $this->grantVerifier->verify($this->signedGrant($agg), self::$issuer, $this->actor($agg), $this->clock->now());
        $statement = $this->issue($agg, $grant);
        $other = $this->issue($agg, $grant);
        $parts = explode('.', $statement->material);
        $otherParts = explode('.', $other->material);
        $swapped = new UnverifiedMaterial($statement->scheme, $parts[0] . '.' . $parts[1] . '.' . $otherParts[2]);
        $this->expectException(AuthenticationFailed::class);
        $this->statementVerifier->verify($swapped, $grant, $this->actor($agg), $this->expected());
    }

    public function testExpiredGrantIsRejected(): void
    {
        $agg = $this->enrollAggregator();
        $grant = $this->grantFor($agg, notAfter: '2026-12-13T21:00:00Z');
        $signed = $this->grantAuthority->signGrant($grant);
        $this->expectException(AuthenticationFailed::class);
        $this->grantVerifier->verify($signed, self::$issuer, $this->actor($agg), $this->clock->now());
    }

    public function testExpiredStatementIsRejected(): void
    {
        $agg = $this->enrollAggregator();
        $grant = $this->grantVerifier->verify($this->signedGrant($agg), self::$issuer, $this->actor($agg), $this->clock->now());
        $statement = $this->issue($agg, $grant);
        $later = UtcTimestamp::parse('2026-12-13T22:02:00Z');
        $expected = new DelegationVerificationContext(
            $this->network,
            $this->sales,
            'Sales',
            'createOrder',
            DelegationBinding::profileW($this->httpFields()),
            $later,
        );
        $this->expectException(AuthenticationFailed::class);
        $this->statementVerifier->verify($statement, $grant, $this->actor($agg), $expected);
    }

    public function testExcessiveStatementLifetimeIsRejected(): void
    {
        $agg = $this->enrollAggregator();
        $grant = $this->grantVerifier->verify($this->signedGrant($agg), self::$issuer, $this->actor($agg), $this->clock->now());
        $this->expectException(AuthorizationDenied::class);
        $this->issue($agg, $grant, ttl: 301);
    }

    public function testRevokedWorkloadInvalidatesDelegationAuthority(): void
    {
        $agg = $this->enrollAggregator();
        $signed = $this->signedGrant($agg);
        $this->membershipRevocations->kind = RevocationObservationKind::Effective;
        $this->expectException(AuthenticationFailed::class);
        $this->grantVerifier->verify($signed, self::$issuer, $this->actor($agg), $this->clock->now());
    }

    public function testRevokedGrantIsRejected(): void
    {
        $agg = $this->enrollAggregator();
        $this->grantRevocations->kind = GrantRevocationObservationKind::Effective;
        $this->expectException(AuthenticationFailed::class);
        $this->grantVerifier->verify($this->signedGrant($agg), self::$issuer, $this->actor($agg), $this->clock->now());
    }

    public function testStaleGrantRevocationIsRejected(): void
    {
        $agg = $this->enrollAggregator();
        $this->grantRevocations->kind = GrantRevocationObservationKind::Stale;
        $this->expectException(AuthenticationFailed::class);
        $this->grantVerifier->verify($this->signedGrant($agg), self::$issuer, $this->actor($agg), $this->clock->now());
    }

    public function testUnavailableGrantRevocationIsRejected(): void
    {
        $agg = $this->enrollAggregator();
        $this->grantRevocations->kind = GrantRevocationObservationKind::Unavailable;
        $this->expectException(AuthenticationFailed::class);
        $this->grantVerifier->verify($this->signedGrant($agg), self::$issuer, $this->actor($agg), $this->clock->now());
    }

    public function testUnsignedMissingGrantRevocationFileIsNotVerifiedAbsence(): void
    {
        $directory = new Rs256GrantRevocationDirectory(self::$issuer);
        $agg = $this->enrollAggregator();
        $grant = $this->grantFor($agg);
        $observation = $directory->observe($grant, $this->clock->now());

        self::assertSame(GrantRevocationObservationKind::Unavailable, $observation->kind);
        self::assertTrue($observation->failsClosed());
    }

    public function testSignedEmptyGrantRevocationSetIsVerifiedAbsence(): void
    {
        $directory = new Rs256GrantRevocationDirectory(self::$issuer);
        $set = new CanonicalGrantRevocationSet(
            $this->network,
            $this->clock->now(),
            UtcTimestamp::parse('2026-12-13T22:01:00Z'),
            [],
        );
        $directory->load($this->grantAuthority->signRevocationSet($set));
        $agg = $this->enrollAggregator();
        $observation = $directory->observe($this->grantFor($agg), $this->clock->now());

        self::assertSame(GrantRevocationObservationKind::Absent, $observation->kind);
        self::assertFalse($observation->failsClosed());
    }

    public function testOlderSignedRevocationSetCannotRestoreARevokedGrant(): void
    {
        $directory = new Rs256GrantRevocationDirectory(self::$issuer);
        $agg = $this->enrollAggregator();
        $grant = $this->grantFor($agg);
        $older = new CanonicalGrantRevocationSet(
            $this->network,
            UtcTimestamp::parse('2026-12-13T21:00:00Z'),
            UtcTimestamp::parse('2026-12-13T22:30:00Z'),
            [],
        );
        $newer = new CanonicalGrantRevocationSet(
            $this->network,
            UtcTimestamp::parse('2026-12-13T21:30:00Z'),
            UtcTimestamp::parse('2026-12-13T22:30:00Z'),
            [new DelegatorGrantRevoke('dgr-1', $grant->grantId, $grant->subjectCredentialId, UtcTimestamp::parse('2026-12-13T21:30:00Z'))],
        );
        $directory->load($this->grantAuthority->signRevocationSet($newer));
        self::assertSame(GrantRevocationObservationKind::Effective, $directory->observe($grant, $this->clock->now())->kind);
        try {
            $directory->load($this->grantAuthority->signRevocationSet($older));
            self::fail('Older revocation set was accepted.');
        } catch (AuthenticationFailed $exception) {
            self::assertStringContainsString('roll back', $exception->getMessage());
        }
        self::assertSame(GrantRevocationObservationKind::Effective, $directory->observe($grant, $this->clock->now())->kind);
        $directory->load($this->grantAuthority->signRevocationSet($newer));
        self::assertSame(GrantRevocationObservationKind::Effective, $directory->observe($grant, $this->clock->now())->kind);
        $conflict = new CanonicalGrantRevocationSet(
            $this->network,
            UtcTimestamp::parse('2026-12-13T21:30:00Z'),
            UtcTimestamp::parse('2026-12-13T22:30:00Z'),
            [],
        );
        $this->expectException(AuthenticationFailed::class);
        $directory->load($this->grantAuthority->signRevocationSet($conflict));
    }

    public function testLaterSnapshotOmittingARevokeDoesNotRestoreTheGrant(): void
    {
        $directory = new Rs256GrantRevocationDirectory(self::$issuer);
        $agg = $this->enrollAggregator();
        $grant = $this->grantFor($agg);
        $directory->load($this->grantAuthority->signRevocationSet(new CanonicalGrantRevocationSet(
            $this->network,
            UtcTimestamp::parse('2026-12-13T21:30:00Z'),
            UtcTimestamp::parse('2026-12-13T22:30:00Z'),
            [new DelegatorGrantRevoke('dgr-1', $grant->grantId, $grant->subjectCredentialId, UtcTimestamp::parse('2026-12-13T21:30:00Z'))],
        )));
        $directory->load($this->grantAuthority->signRevocationSet(new CanonicalGrantRevocationSet(
            $this->network,
            UtcTimestamp::parse('2026-12-13T21:45:00Z'),
            UtcTimestamp::parse('2026-12-13T22:30:00Z'),
            [],
        )));
        self::assertSame(GrantRevocationObservationKind::Effective, $directory->observe($grant, $this->clock->now())->kind);
    }

    public function testRestartSafeCheckpointRejectsOlderSignedSet(): void
    {
        $path = sys_get_temp_dir() . '/mesh-grant-revocation-' . bin2hex(random_bytes(8)) . '.json';
        try {
            $agg = $this->enrollAggregator();
            $grant = $this->grantFor($agg);
            $empty = new CanonicalGrantRevocationSet(
                $this->network,
                UtcTimestamp::parse('2026-12-13T21:00:00Z'),
                UtcTimestamp::parse('2026-12-13T22:30:00Z'),
                [],
            );
            $revoking = new CanonicalGrantRevocationSet(
                $this->network,
                UtcTimestamp::parse('2026-12-13T21:30:00Z'),
                UtcTimestamp::parse('2026-12-13T22:30:00Z'),
                [new DelegatorGrantRevoke('dgr-1', $grant->grantId, $grant->subjectCredentialId, UtcTimestamp::parse('2026-12-13T21:30:00Z'))],
            );
            $first = new Rs256GrantRevocationDirectory(self::$issuer, new FileGrantRevocationCheckpoint($path));
            $first->load($this->grantAuthority->signRevocationSet($empty));
            $first->load($this->grantAuthority->signRevocationSet($revoking));
            self::assertSame(GrantRevocationObservationKind::Effective, $first->observe($grant, $this->clock->now())->kind);

            $restarted = new Rs256GrantRevocationDirectory(self::$issuer, new FileGrantRevocationCheckpoint($path));
            self::assertSame(GrantRevocationObservationKind::Effective, $restarted->observe($grant, $this->clock->now())->kind);
            try {
                $restarted->load($this->grantAuthority->signRevocationSet($empty));
                self::fail('Older revocation set was accepted after restart.');
            } catch (AuthenticationFailed $exception) {
                self::assertStringContainsString('roll back', $exception->getMessage());
            }
            self::assertSame(GrantRevocationObservationKind::Effective, $restarted->observe($grant, $this->clock->now())->kind);
        } finally {
            @unlink($path);
            @unlink($path . '.tmp');
        }
    }

    public function testMissingCheckpointStaysUnavailable(): void
    {
        $path = sys_get_temp_dir() . '/mesh-grant-revocation-missing-' . bin2hex(random_bytes(8)) . '.json';
        $directory = new Rs256GrantRevocationDirectory(self::$issuer, new FileGrantRevocationCheckpoint($path));
        $agg = $this->enrollAggregator();
        self::assertSame(
            GrantRevocationObservationKind::Unavailable,
            $directory->observe($this->grantFor($agg), $this->clock->now())->kind,
        );
    }

    public function testInvalidRevocationSnapshotDoesNotClearAcceptedKnowledge(): void
    {
        $directory = new Rs256GrantRevocationDirectory(self::$issuer);
        $agg = $this->enrollAggregator();
        $grant = $this->grantFor($agg);
        $set = new CanonicalGrantRevocationSet(
            $this->network,
            $this->clock->now(),
            UtcTimestamp::parse('2026-12-13T22:01:00Z'),
            [new DelegatorGrantRevoke('dgr-1', $grant->grantId, $grant->subjectCredentialId, $this->clock->now())],
        );
        $directory->load($this->grantAuthority->signRevocationSet($set));
        $forged = new SignedDocument(
            $set->encode(),
            (new Rs256Signer($grant->subjectPublicKeyId, self::$aggregatorNode->privateKey()))
                ->sign($set->encode(), $grant->subjectPublicKeyId),
            1,
        );
        try {
            $directory->load($forged);
            self::fail('Forged revocation snapshot was accepted.');
        } catch (AuthenticationFailed) {
        }
        self::assertSame(GrantRevocationObservationKind::Effective, $directory->observe($grant, $this->clock->now())->kind);
    }

    public function testWrongNetworkRevocationSetIsUnverifiedAndRestartIsUnavailable(): void
    {
        $directory = new Rs256GrantRevocationDirectory(self::$issuer);
        $agg = $this->enrollAggregator();
        $grant = $this->grantFor($agg);
        $other = new CanonicalGrantRevocationSet(
            new NetworkId('othernet'),
            $this->clock->now(),
            UtcTimestamp::parse('2026-12-13T22:01:00Z'),
            [],
        );
        $directory->load($this->grantAuthority->signRevocationSet($other));
        self::assertSame(GrantRevocationObservationKind::Unverified, $directory->observe($grant, $this->clock->now())->kind);
        $restarted = new Rs256GrantRevocationDirectory(self::$issuer);
        self::assertSame(GrantRevocationObservationKind::Unavailable, $restarted->observe($grant, $this->clock->now())->kind);
    }

    public function testStaleLoadedRevocationSetFailsClosed(): void
    {
        $directory = new Rs256GrantRevocationDirectory(self::$issuer);
        $agg = $this->enrollAggregator();
        $set = new CanonicalGrantRevocationSet(
            $this->network,
            UtcTimestamp::parse('2026-12-13T21:00:00Z'),
            UtcTimestamp::parse('2026-12-13T21:01:00Z'),
            [],
        );
        $directory->load($this->grantAuthority->signRevocationSet($set));
        self::assertSame(
            GrantRevocationObservationKind::Stale,
            $directory->observe($this->grantFor($agg), $this->clock->now())->kind,
        );
    }

    public function testNonzeroDelegationDepthIsRejected(): void
    {
        $agg = $this->enrollAggregator();
        $grant = $this->grantVerifier->verify($this->signedGrant($agg), self::$issuer, $this->actor($agg), $this->clock->now());
        $claims = $this->claimsFrom($agg, $grant);
        $payload = json_decode($claims->canonicalJson(), true, 8, JSON_THROW_ON_ERROR);
        self::assertIsArray($payload);
        $payload['hlm'] = 1;
        ksort($payload);
        $json = json_encode($payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        $material = $this->signRaw($json, $grant->subjectPublicKeyId, self::$aggregatorNode);
        $this->expectException(AuthenticationFailed::class);
        $this->statementVerifier->verify($material, $grant, $this->actor($agg), $this->expected());
    }

    public function testCredentialReplacementInvalidatesTheGrant(): void
    {
        $agg = $this->enrollAggregator();
        $signed = $this->signedGrant($agg);
        $replacement = $this->enroll(self::$rotatedNode, $this->aggregator, new InstanceId('aggregator-02'));
        $this->expectException(AuthenticationFailed::class);
        $this->grantVerifier->verify($signed, self::$issuer, $this->actor($replacement), $this->clock->now());
    }

    public function testIssuerKeyRotationRejectsTheOldGrantSignature(): void
    {
        $agg = $this->enrollAggregator();
        $signed = $this->signedGrant($agg);
        $rotated = Rs256TrustAnchors::create(new KeyId('issuer-rotated'), self::$otherAuthority->publicPem());
        $verifier = new Rs256DelegatorGrantVerifier(
            $this->directory,
            $this->membershipRevocations,
            $this->grantRevocations,
            $rotated,
        );
        $this->expectException(AuthenticationFailed::class);
        $verifier->verify($signed, $rotated, $this->actor($agg), $this->clock->now());
    }

    public function testMemberKeyRotationRejectsGrantBoundToThePreviousKey(): void
    {
        $agg = $this->enrollAggregator();
        $grant = $this->grantFor($agg);
        $rotatedKey = MemberKeyId::fromPublicPem(self::$rotatedNode->publicPem());
        $rotatedGrant = new DelegatorGrant(
            $grant->grantId,
            1,
            $grant->networkId,
            $grant->subjectCredentialId,
            $grant->subjectServiceId,
            $grant->subjectInstanceId,
            $rotatedKey,
            $grant->issuerKeyId,
            $grant->trustedUserIssuers,
            $grant->maxPermissions,
            $grant->allowedDestinationServices,
            $grant->allowedOperations,
            $grant->tenant,
            $grant->maxTtlSeconds,
            $grant->maxHopLimit,
            $grant->notBefore,
            $grant->notAfter,
        );
        $signed = $this->grantAuthority->signGrant($rotatedGrant);
        $this->expectException(AuthenticationFailed::class);
        $this->grantVerifier->verify($signed, self::$issuer, $this->actor($agg), $this->clock->now());
    }

    public function testMissingSourceUserExpiryRejectsIssuance(): void
    {
        $agg = $this->enrollAggregator();
        $grant = $this->grantVerifier->verify($this->signedGrant($agg), self::$issuer, $this->actor($agg), $this->clock->now());
        $this->expectException(AuthenticationFailed::class);
        $this->issue($agg, $grant, sourceExp: 0);
    }

    public function testEmptyDestinationAllowlistAuthorizesNoHop(): void
    {
        $agg = $this->enrollAggregator();
        $grant = $this->grantFor($agg, destinations: []);
        $signed = $this->grantAuthority->signGrant($grant);
        $verified = $this->grantVerifier->verify($signed, self::$issuer, $this->actor($agg), $this->clock->now());
        $this->expectException(AuthorizationDenied::class);
        $this->issue($agg, $verified);
    }

    public function testMeasuredGrantAndDelegationTimings(): void
    {
        $agg = $this->enrollAggregator();
        $signedGrant = $this->signedGrant($agg);
        $actor = $this->actor($agg);
        $grant = $this->grantVerifier->verify($signedGrant, self::$issuer, $actor, $this->clock->now());
        $rounds = 20;
        $verifyGrant = [];
        $signStatement = [];
        $verifyStatement = [];
        for ($i = 0; $i < $rounds; $i++) {
            $start = hrtime(true);
            $this->grantVerifier->verify($signedGrant, self::$issuer, $actor, $this->clock->now());
            $verifyGrant[] = hrtime(true) - $start;
            $start = hrtime(true);
            $statement = $this->issue($agg, $grant);
            $signStatement[] = hrtime(true) - $start;
            $expected = $this->expected();
            $start = hrtime(true);
            $this->statementVerifier->verify($statement, $grant, $actor, $expected);
            $verifyStatement[] = hrtime(true) - $start;
            $this->statementVerifier = new Rs256UserDelegationVerifier($this->directory, new InMemoryReplayGuard());
        }
        $grantMs = array_sum($verifyGrant) / $rounds / 1e6;
        $signMs = array_sum($signStatement) / $rounds / 1e6;
        $verifyMs = array_sum($verifyStatement) / $rounds / 1e6;
        fwrite(
            STDERR,
            sprintf(
                "\nmeasured_ms grant_verify=%.3f delegation_sign=%.3f delegation_verify=%.3f rounds=%d (hrtime, not estimates)\n",
                $grantMs,
                $signMs,
                $verifyMs,
                $rounds,
            ),
        );
        self::assertGreaterThan(0.0, $grantMs);
        self::assertGreaterThan(0.0, $signMs);
        self::assertGreaterThan(0.0, $verifyMs);
    }

    private function destination(): Rs256DelegatedAuthentication
    {
        return new Rs256DelegatedAuthentication($this->grantVerifier, $this->statementVerifier, self::$issuer);
    }

    private function enrollAggregator(): EnrollmentResult
    {
        return $this->enroll(self::$aggregatorNode, $this->aggregator, $this->aggregatorInstance);
    }

    private function enroll(RsaKeyPair $node, ServiceId $service, InstanceId $instance): EnrollmentResult
    {
        $keyId = MemberKeyId::fromPublicPem($node->publicPem());
        $challenge = $this->enrollment->issueChallenge($this->network, $service, $instance, $keyId);

        return $this->enrollment->enroll(
            new EnrollmentRequest($this->network, $service, $instance, $keyId, new PublicMaterial($node->publicPem()), $challenge),
            (new Rs256Signer($keyId, $node->privateKey()))->sign($challenge, $keyId),
        );
    }

    /**
     * @param list<string> $destinations
     */
    private function grantFor(
        EnrollmentResult $agg,
        string $issuer = 'issuer-2026',
        array $destinations = ['sales'],
        string $notAfter = '2026-12-14T00:00:00Z',
    ): DelegatorGrant {
        return new DelegatorGrant(
            new GrantId('agg-01-delegator-2026'),
            1,
            $this->network,
            $agg->credential->credentialId,
            $agg->credential->serviceId,
            $agg->credential->instanceId,
            $agg->credential->publicKeyId,
            new KeyId($issuer),
            ['https://auth.example'],
            ['order.create'],
            $destinations,
            ['Sales.createOrder'],
            TenantRestriction::none(),
            60,
            0,
            UtcTimestamp::parse('2026-12-13T00:00:00Z'),
            UtcTimestamp::parse($notAfter),
        );
    }

    private function signedGrant(EnrollmentResult $agg): SignedDocument
    {
        return $this->grantAuthority->signGrant($this->grantFor($agg));
    }

    /**
     * @param list<string> $permissions
     */
    private function issue(
        EnrollmentResult $agg,
        DelegatorGrant $grant,
        array $permissions = ['order.create'],
        ?string $tenant = null,
        string $destination = 'sales',
        string $method = 'createOrder',
        int $ttl = 60,
        ?int $sourceExp = null,
    ): UnverifiedMaterial {
        $expiry = $sourceExp ?? $this->clock->now()->instant->getTimestamp() + 600;
        $issuer = new Rs256UserDelegationIssuer(
            self::$aggregatorNode->privateKey(),
            self::$aggregatorNode->publicPem(),
            $this->directory,
            $this->clock,
            new DelegationAuthorityPolicy(),
        );

        return $issuer->issue(
            $grant,
            $this->user(),
            $this->actor($agg),
            $this->roles(),
            $destination,
            'Sales',
            $method,
            DelegationBinding::profileW($this->httpFields()),
            $ttl,
            $expiry,
            $tenant,
            $permissions,
        );
    }

    private function claimsFrom(EnrollmentResult $agg, DelegatorGrant $grant): UserDelegationClaims
    {
        $now = $this->clock->now()->instant->getTimestamp();

        return new UserDelegationClaims(
            $grant->grantId,
            $grant->networkId,
            $agg->credential->credentialId,
            $agg->credential->serviceId,
            $agg->credential->instanceId,
            '42',
            'https://auth.example',
            'aggregator',
            ['clerk'],
            $this->sales,
            'Sales',
            'createOrder',
            ['order.create'],
            null,
            $now,
            $now + 60,
            'delegationjti0001',
            DelegationBinding::profileW($this->httpFields()),
            0,
            $now + 600,
        );
    }

    private function signClaims(UserDelegationClaims $claims, RsaKeyPair $node, KeyId $keyId): UnverifiedMaterial
    {
        return $this->signRaw($claims->canonicalJson(), $keyId, $node);
    }

    private function signRaw(string $payloadJson, KeyId $keyId, RsaKeyPair $node): UnverifiedMaterial
    {
        $headerJson = json_encode(['alg' => Rs256::NAME, 'kid' => $keyId->value], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        $header = Base64Url::encode($headerJson);
        $payload = Base64Url::encode($payloadJson);
        $signingInput = $header . '.' . $payload;

        return new UnverifiedMaterial(
            UserDelegationStatement::SCHEME,
            $signingInput . '.' . Base64Url::encode($node->privateKey()->signSha256($signingInput)),
        );
    }

    /**
     * @param callable(array<mixed>): array<mixed> $mutator
     */
    private function mutateStatement(UnverifiedMaterial $statement, callable $mutator): UnverifiedMaterial
    {
        $parts = explode('.', $statement->material);
        $decoded = json_decode(Base64Url::decode($parts[1]), true, 8, JSON_THROW_ON_ERROR);
        self::assertIsArray($decoded);
        $mutated = $mutator($decoded);
        ksort($mutated);
        $payload = Base64Url::encode(json_encode($mutated, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));

        return new UnverifiedMaterial($statement->scheme, $parts[0] . '.' . $payload . '.' . $parts[2]);
    }

    private function statementPayload(UnverifiedMaterial $statement): string
    {
        $parts = explode('.', $statement->material);

        return Base64Url::decode($parts[1]);
    }

    private function actor(EnrollmentResult $result): VerifiedWorkloadContext
    {
        return new VerifiedWorkloadContext(
            $result->credential->networkId,
            $result->credential->serviceId,
            $result->credential->instanceId,
            $result->credential->credentialId,
        );
    }

    private function user(): VerifiedUserContext
    {
        return new VerifiedUserContext('42', 'https://auth.example', ['clerk'], 'aggregator');
    }

    private function roles(): RolePermissionMap
    {
        return new RolePermissionMap(['clerk' => ['order.create']]);
    }

    private function expected(): DelegationVerificationContext
    {
        return new DelegationVerificationContext(
            $this->network,
            $this->sales,
            'Sales',
            'createOrder',
            DelegationBinding::profileW($this->httpFields()),
            $this->clock->now(),
        );
    }

    /**
     * @return list<string>
     */
    private function httpFields(): array
    {
        return [
            'POST',
            'sales',
            '/api/Sales/createOrder',
            '0',
            str_repeat('a', 64),
            'application/json',
            '',
            '',
        ];
    }
}

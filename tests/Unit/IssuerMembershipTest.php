<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Tests\Unit;

use Gemvc\Mesh\Contracts\Exception\MembershipRejected;
use Gemvc\Mesh\Contracts\Identity\CredentialId;
use Gemvc\Mesh\Contracts\Identity\InstanceId;
use Gemvc\Mesh\Contracts\Identity\KeyId;
use Gemvc\Mesh\Contracts\Identity\MembershipCredential;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Identity\RevocationRecord;
use Gemvc\Mesh\Contracts\Identity\ServiceId;
use Gemvc\Mesh\Contracts\Identity\SubjectKind;
use Gemvc\Mesh\Contracts\Identity\TrustAnchor;
use Gemvc\Mesh\Contracts\Node\CapabilitySet;
use Gemvc\Mesh\Contracts\Node\NodeCapability;
use Gemvc\Mesh\Contracts\Security\MembershipState;
use Gemvc\Mesh\Contracts\Security\RevocationObservation;
use Gemvc\Mesh\Contracts\Security\RevocationObservationKind;
use Gemvc\Mesh\Contracts\Security\SignedDocument;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;
use Gemvc\Mesh\Identity\Crypto\RsaKeyPair;
use Gemvc\Mesh\Identity\Jws\Rs256SignatureVerifier;
use Gemvc\Mesh\Identity\Jws\Rs256Signer;
use Gemvc\Mesh\Identity\Membership\CanonicalMembership;
use Gemvc\Mesh\Identity\Membership\MembershipAssessment;
use Gemvc\Mesh\Identity\Membership\MembershipAssessor;
use Gemvc\Mesh\Identity\Trust\Rs256TrustAnchors;
use PHPUnit\Framework\TestCase;

final class IssuerMembershipTest extends TestCase
{
    private static RsaKeyPair $authority;

    private static RsaKeyPair $member;

    private static KeyId $issuerId;

    private static KeyId $memberId;

    private static TrustAnchor $issuer;

    public static function setUpBeforeClass(): void
    {
        self::$authority = RsaKeyPair::generate();
        self::$member = RsaKeyPair::generate();
        self::$issuerId = new KeyId('issuer-2026');
        self::$memberId = new KeyId('member-2026');
        self::$issuer = Rs256TrustAnchors::create(self::$issuerId, self::$authority->publicPem());
    }

    public function testAuthorityCanSignForADifferentMemberKey(): void
    {
        self::assertNotSame(self::$authority->publicPem(), self::$member->publicPem());
        $assessment = $this->assess($this->authoritySigned([NodeCapability::Aggregator]));

        self::assertSame(MembershipState::Active, $assessment->state);
        self::assertNotNull($assessment->credential);
        self::assertSame(self::$memberId->value, $assessment->credential->publicKeyId->value);
        self::assertSame(self::$issuerId->value, $assessment->credential->issuerKeyId->value);
        self::assertTrue($assessment->credential->authorizes(NodeCapability::Aggregator));
        self::assertFalse($assessment->credential->authorizes(NodeCapability::Registry));
    }

    public function testMemberCannotGrantItselfMembership(): void
    {
        $signed = $this->signedBy(
            self::$member,
            self::$memberId,
            $this->credential(self::$memberId, self::$memberId, [NodeCapability::Aggregator]),
        );

        $this->expectException(MembershipRejected::class);
        $this->assess($signed);
    }

    public function testUntrustedIssuerIsRejected(): void
    {
        $other = RsaKeyPair::generate();
        $otherId = new KeyId('other-2026');
        $signed = $this->signedBy(
            $other,
            $otherId,
            $this->credential(self::$memberId, $otherId, [NodeCapability::Aggregator]),
        );

        $this->expectException(MembershipRejected::class);
        $this->assess($signed);
    }

    public function testValidSignatureDoesNotAuthorizeADifferentIssuerId(): void
    {
        $signed = $this->signedBy(
            self::$authority,
            self::$issuerId,
            $this->credential(self::$memberId, self::$memberId, [NodeCapability::Aggregator]),
        );
        (new Rs256SignatureVerifier())->verify($signed, self::$issuer);
        $assessment = $this->assess($signed);

        self::assertSame(MembershipState::Untrusted, $assessment->state);
        self::assertNull($assessment->credential);
    }

    public function testModifiedIssuerKeyIdIsRejected(): void
    {
        $this->expectRejectedTamper('issuer-2026', 'issuer-2027');
    }

    public function testModifiedMemberKeyIdIsRejected(): void
    {
        $this->expectRejectedTamper('member-2026', 'member-2027');
    }

    public function testModifiedCapabilityGrantIsRejected(): void
    {
        $this->expectRejectedTamper('aggregator', 'registry');
    }

    public function testWrongNetworkIsRejected(): void
    {
        $assessment = $this->assess($this->authoritySigned([NodeCapability::Aggregator]), network: new NetworkId('other'));

        self::assertSame(MembershipState::Untrusted, $assessment->state);
        self::assertNull($assessment->credential);
    }

    public function testExpiredMembershipIsRejected(): void
    {
        $assessment = $this->assess(
            $this->authoritySigned([NodeCapability::Aggregator]),
            UtcTimestamp::parse('2026-12-12T12:00:00Z'),
        );

        self::assertSame(MembershipState::Expired, $assessment->state);
        self::assertNull($assessment->credential);
    }

    public function testApplicableRevocationIsEnforced(): void
    {
        $signed = $this->authoritySigned([NodeCapability::Aggregator]);
        $at = UtcTimestamp::parse('2026-12-11T18:00:00Z');
        $records = [
            new RevocationRecord('rev-c', SubjectKind::Credential, 'cred-1', $at),
            new RevocationRecord('rev-i', SubjectKind::Instance, 'payment-1', $at),
            new RevocationRecord('rev-s', SubjectKind::Service, 'payment', $at),
        ];
        foreach ($records as $record) {
            $assessment = $this->assess($signed, revocation: $this->effective($record));
            self::assertSame(MembershipState::Revoked, $assessment->state);
            self::assertNull($assessment->credential);
        }
    }

    public function testUnrelatedRevocationIsNotRevocationOrAbsence(): void
    {
        $signed = $this->authoritySigned([NodeCapability::Aggregator]);
        $at = UtcTimestamp::parse('2026-12-11T18:00:00Z');
        $records = [
            new RevocationRecord('rev-x', SubjectKind::Credential, 'cred-2', $at),
            new RevocationRecord('rev-y', SubjectKind::Service, 'billing', $at),
        ];
        foreach ($records as $record) {
            $assessment = $this->assess($signed, revocation: $this->effective($record));
            self::assertSame(MembershipState::UnrelatedRevocation, $assessment->state);
            self::assertNull($assessment->credential);
        }
    }

    public function testStaleAndUnverifiedRevocationFailClosed(): void
    {
        $signed = $this->authoritySigned([NodeCapability::Aggregator]);
        $at = UtcTimestamp::parse('2026-12-11T18:00:00Z');
        $stale = new RevocationObservation(RevocationObservationKind::Stale, $at, $at, null);
        $unavailable = new RevocationObservation(RevocationObservationKind::Unavailable, $at, null, null);

        $staleResult = $this->assess($signed, revocation: $stale);
        $unavailableResult = $this->assess($signed, revocation: $unavailable);

        self::assertSame(MembershipState::StaleRevocation, $staleResult->state);
        self::assertNull($staleResult->credential);
        self::assertSame(MembershipState::RevocationUnavailable, $unavailableResult->state);
        self::assertNull($unavailableResult->credential);
    }

    public function testLegacyMembershipCannotBypassIssuerValidation(): void
    {
        $legacy = '{"authorized_capabilities":["aggregator"],"credential_id":"cred-1","instance_id":"payment-1","network_id":"acme","not_after":"2026-12-12T12:00:00Z","not_before":"2026-12-11T12:00:00Z","public_key_id":"member-2026","service_id":"payment"}';
        self::assertStringNotContainsString('issuer_key_id', $legacy);
        $signed = new SignedDocument(
            $legacy,
            (new Rs256Signer(self::$issuerId, self::$authority->privateKey()))->sign($legacy, self::$issuerId),
            1,
        );
        (new Rs256SignatureVerifier())->verify($signed, self::$issuer);

        $this->expectException(MembershipRejected::class);
        $this->expectExceptionMessage('0.1.0');
        $this->assess($signed);
    }

    /** @param list<NodeCapability> $capabilities */
    private function authoritySigned(array $capabilities): SignedDocument
    {
        return $this->signedBy(
            self::$authority,
            self::$issuerId,
            $this->credential(self::$memberId, self::$issuerId, $capabilities),
        );
    }

    private function signedBy(RsaKeyPair $pair, KeyId $signerId, MembershipCredential $credential): SignedDocument
    {
        $payload = CanonicalMembership::encode($credential);

        return new SignedDocument(
            $payload,
            (new Rs256Signer($signerId, $pair->privateKey()))->sign($payload, $signerId),
            1,
        );
    }

    /**
     * @param list<NodeCapability> $capabilities
     */
    private function credential(KeyId $memberId, KeyId $issuerId, array $capabilities): MembershipCredential
    {
        return new MembershipCredential(
            new CredentialId('cred-1'),
            new NetworkId('acme'),
            new ServiceId('payment'),
            new InstanceId('payment-1'),
            $memberId,
            $issuerId,
            CapabilitySet::authorized($capabilities),
            UtcTimestamp::parse('2026-12-11T12:00:00Z'),
            UtcTimestamp::parse('2026-12-12T12:00:00Z'),
        );
    }

    private function assess(
        SignedDocument $document,
        ?UtcTimestamp $now = null,
        ?RevocationObservation $revocation = null,
        ?NetworkId $network = null,
    ): MembershipAssessment {
        return (new MembershipAssessor())->assess(
            $document,
            self::$issuer,
            $network ?? new NetworkId('acme'),
            $now ?? UtcTimestamp::parse('2026-12-11T18:00:00Z'),
            $revocation ?? $this->absent(),
        );
    }

    private function absent(): RevocationObservation
    {
        return new RevocationObservation(
            RevocationObservationKind::Absent,
            UtcTimestamp::parse('2026-12-11T18:00:00Z'),
            UtcTimestamp::parse('2026-12-11T18:01:00Z'),
            null,
        );
    }

    private function effective(RevocationRecord $record): RevocationObservation
    {
        return new RevocationObservation(
            RevocationObservationKind::Effective,
            UtcTimestamp::parse('2026-12-11T18:00:00Z'),
            UtcTimestamp::parse('2026-12-11T18:01:00Z'),
            $record,
        );
    }

    private function expectRejectedTamper(string $from, string $to): void
    {
        $signed = $this->authoritySigned([NodeCapability::Aggregator]);
        $tampered = str_replace($from, $to, $signed->payloadJson);
        self::assertNotSame($signed->payloadJson, $tampered);

        $this->expectException(MembershipRejected::class);
        $this->assess(new SignedDocument($tampered, $signed->signature, 1));
    }
}

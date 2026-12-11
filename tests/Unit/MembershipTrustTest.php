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
use Gemvc\Mesh\Contracts\Support\PublicMaterial;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;
use Gemvc\Mesh\Identity\Crypto\RsaKeyPair;
use Gemvc\Mesh\Identity\Jws\Rs256Signer;
use Gemvc\Mesh\Identity\Membership\CanonicalMembership;
use Gemvc\Mesh\Identity\Membership\MembershipAssessor;
use Gemvc\Mesh\Identity\Trust\MembershipTrustPolicy;
use Gemvc\Mesh\Identity\Trust\Rs256TrustAnchors;
use PHPUnit\Framework\TestCase;

final class MembershipTrustTest extends TestCase
{
    private KeyId $memberId;

    private KeyId $issuerId;

    private TrustAnchor $anchor;

    private MembershipCredential $credential;

    protected function setUp(): void
    {
        $this->memberId = new KeyId('member-2026');
        $this->issuerId = new KeyId('issuer-2026');
        $this->anchor = new TrustAnchor($this->issuerId, 'RS256', new PublicMaterial('public-key-material'));
        $this->credential = $this->credentialFor($this->memberId, $this->issuerId, [NodeCapability::Aggregator]);
    }

    public function testActiveMembershipRequiresAFreshAbsenceInsideTheWindow(): void
    {
        $state = (new MembershipTrustPolicy())->evaluate(
            $this->credential,
            $this->anchor,
            UtcTimestamp::parse('2026-12-11T18:00:00Z'),
            $this->absent(),
        );

        self::assertSame(MembershipState::Active, $state);
    }

    public function testNotYetValidAndExpiredShareThePublishedExpiredState(): void
    {
        $policy = new MembershipTrustPolicy();
        $before = $policy->evaluate(
            $this->credential,
            $this->anchor,
            UtcTimestamp::parse('2026-12-11T11:59:59Z'),
            $this->absent(),
        );
        $after = $policy->evaluate(
            $this->credential,
            $this->anchor,
            UtcTimestamp::parse('2026-12-12T12:00:00Z'),
            $this->absent(),
        );

        self::assertSame(MembershipState::Expired, $before);
        self::assertSame(MembershipState::Expired, $after);
    }

    public function testRevocationStatesStayDistinctAndFailClosed(): void
    {
        $policy = new MembershipTrustPolicy();
        $now = UtcTimestamp::parse('2026-12-11T18:00:00Z');

        self::assertSame(MembershipState::Revoked, $policy->evaluate($this->credential, $this->anchor, $now, $this->effective()));
        self::assertSame(
            MembershipState::Revoked,
            $policy->evaluate($this->credential, $this->anchor, UtcTimestamp::parse('2026-12-13T00:00:00Z'), $this->effective()),
        );
        self::assertSame(MembershipState::StaleRevocation, $policy->evaluate($this->credential, $this->anchor, $now, $this->stale()));
        self::assertSame(MembershipState::RevocationUnavailable, $policy->evaluate($this->credential, $this->anchor, $now, $this->unavailable()));
        self::assertSame(MembershipState::UnrelatedRevocation, $policy->evaluate($this->credential, $this->anchor, $now, $this->unrelated()));
        self::assertSame(MembershipState::StaleRevocation, $policy->evaluate($this->credential, $this->anchor, $now, $this->staleUnrelatedRecord()));
    }

    public function testMemberKeyDoesNotSatisfyTheIssuerAnchor(): void
    {
        $state = (new MembershipTrustPolicy())->evaluate(
            $this->credential,
            new TrustAnchor($this->memberId, 'RS256', new PublicMaterial('public-key-material')),
            UtcTimestamp::parse('2026-12-11T18:00:00Z'),
            $this->absent(),
        );

        self::assertSame(MembershipState::Untrusted, $state);
    }

    public function testAnchorKeyMismatchIsUntrusted(): void
    {
        $state = (new MembershipTrustPolicy())->evaluate(
            $this->credential,
            new TrustAnchor(new KeyId('other-key'), 'RS256', new PublicMaterial('public-key-material')),
            UtcTimestamp::parse('2026-12-11T18:00:00Z'),
            $this->absent(),
        );

        self::assertSame(MembershipState::Untrusted, $state);
    }

    public function testAuthorizedCapabilitiesComeFromTheVerifiedPayload(): void
    {
        $pair = RsaKeyPair::generate();
        $anchor = Rs256TrustAnchors::create($this->issuerId, $pair->publicPem());
        $credential = $this->credentialFor($this->memberId, $this->issuerId, [NodeCapability::Aggregator]);
        $payload = CanonicalMembership::encode($credential);
        $signed = new SignedDocument($payload, (new Rs256Signer($this->issuerId, $pair->privateKey()))->sign($payload, $this->issuerId), 1);
        $assessment = (new MembershipAssessor())->assess($signed, $anchor, new NetworkId('acme'), UtcTimestamp::parse('2026-12-11T18:00:00Z'), $this->absent());

        self::assertSame(MembershipState::Active, $assessment->state);
        self::assertNotNull($assessment->credential);
        self::assertTrue($assessment->credential->authorizes(NodeCapability::Aggregator));
        self::assertFalse($assessment->credential->authorizes(NodeCapability::Registry));
        $effective = CapabilitySet::effective(
            [NodeCapability::Aggregator, NodeCapability::Registry],
            [NodeCapability::Aggregator, NodeCapability::Registry],
            $assessment->credential->authorizedCapabilities->capabilities,
        );
        self::assertTrue($effective->allows(NodeCapability::Aggregator));
        self::assertFalse($effective->allows(NodeCapability::Registry));
    }

    public function testChangedCapabilityBytesAreRejected(): void
    {
        $pair = RsaKeyPair::generate();
        $anchor = Rs256TrustAnchors::create($this->issuerId, $pair->publicPem());
        $payload = CanonicalMembership::encode($this->credentialFor($this->memberId, $this->issuerId, [NodeCapability::Aggregator]));
        $signature = (new Rs256Signer($this->issuerId, $pair->privateKey()))->sign($payload, $this->issuerId);
        $tampered = str_replace('aggregator', 'registry', $payload);
        self::assertNotSame($payload, $tampered);

        $this->expectException(MembershipRejected::class);
        (new MembershipAssessor())->assess(
            new SignedDocument($tampered, $signature, 1),
            $anchor,
            new NetworkId('acme'),
            UtcTimestamp::parse('2026-12-11T18:00:00Z'),
            $this->absent(),
        );
    }

    public function testRevokedCredentialDoesNotExposeCapabilities(): void
    {
        $pair = RsaKeyPair::generate();
        $anchor = Rs256TrustAnchors::create($this->issuerId, $pair->publicPem());
        $payload = CanonicalMembership::encode($this->credentialFor($this->memberId, $this->issuerId, [NodeCapability::Registry]));
        $signed = new SignedDocument($payload, (new Rs256Signer($this->issuerId, $pair->privateKey()))->sign($payload, $this->issuerId), 1);
        $assessment = (new MembershipAssessor())->assess(
            $signed,
            $anchor,
            new NetworkId('acme'),
            UtcTimestamp::parse('2026-12-11T18:00:00Z'),
            $this->effective(),
        );

        self::assertSame(MembershipState::Revoked, $assessment->state);
        self::assertNull($assessment->credential);
    }

    public function testNonCanonicalMembershipJsonIsRejectedAfterAValidSignature(): void
    {
        $pair = RsaKeyPair::generate();
        $anchor = Rs256TrustAnchors::create($this->issuerId, $pair->publicPem());
        $canonical = CanonicalMembership::encode($this->credentialFor($this->memberId, $this->issuerId, []));
        $pretty = json_encode(json_decode($canonical, true, 8, JSON_THROW_ON_ERROR), JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR);
        $signed = new SignedDocument($pretty, (new Rs256Signer($this->issuerId, $pair->privateKey()))->sign($pretty, $this->issuerId), 1);

        $this->expectException(MembershipRejected::class);
        $this->expectExceptionMessage('Membership payload is not the canonical JSON form.');
        (new MembershipAssessor())->assess($signed, $anchor, new NetworkId('acme'), UtcTimestamp::parse('2026-12-11T18:00:00Z'), $this->absent());
    }

    /** @param list<NodeCapability> $capabilities */
    private function credentialFor(KeyId $memberId, KeyId $issuerId, array $capabilities): MembershipCredential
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

    private function absent(): RevocationObservation
    {
        return new RevocationObservation(
            RevocationObservationKind::Absent,
            UtcTimestamp::parse('2026-12-11T18:00:00Z'),
            UtcTimestamp::parse('2026-12-11T18:01:00Z'),
            null,
        );
    }

    private function effective(): RevocationObservation
    {
        $at = UtcTimestamp::parse('2026-12-11T18:00:00Z');

        return new RevocationObservation(
            RevocationObservationKind::Effective,
            $at,
            UtcTimestamp::parse('2026-12-11T18:01:00Z'),
            new RevocationRecord('rev-1', SubjectKind::Instance, 'payment-1', $at),
        );
    }

    private function unrelated(): RevocationObservation
    {
        $at = UtcTimestamp::parse('2026-12-11T18:00:00Z');

        return new RevocationObservation(
            RevocationObservationKind::Effective,
            $at,
            UtcTimestamp::parse('2026-12-11T18:01:00Z'),
            new RevocationRecord('rev-9', SubjectKind::Credential, 'cred-9', $at),
        );
    }

    private function staleUnrelatedRecord(): RevocationObservation
    {
        $at = UtcTimestamp::parse('2026-12-11T18:00:00Z');

        return new RevocationObservation(
            RevocationObservationKind::Stale,
            $at,
            $at,
            new RevocationRecord('rev-9', SubjectKind::Credential, 'cred-9', $at),
        );
    }

    private function stale(): RevocationObservation
    {
        $at = UtcTimestamp::parse('2026-12-11T18:00:00Z');

        return new RevocationObservation(RevocationObservationKind::Stale, $at, $at, null);
    }

    private function unavailable(): RevocationObservation
    {
        return new RevocationObservation(
            RevocationObservationKind::Unavailable,
            UtcTimestamp::parse('2026-12-11T18:00:00Z'),
            null,
            null,
        );
    }
}

<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Enrollment;

use Gemvc\Mesh\Contracts\Exception\InvalidContractException;
use Gemvc\Mesh\Contracts\Exception\MembershipRejected;
use Gemvc\Mesh\Contracts\Exception\ReplayRejectedException;
use Gemvc\Mesh\Contracts\Identity\CredentialId;
use Gemvc\Mesh\Contracts\Identity\Enrollment;
use Gemvc\Mesh\Contracts\Identity\EnrollmentRequest;
use Gemvc\Mesh\Contracts\Identity\EnrollmentResult;
use Gemvc\Mesh\Contracts\Identity\InstanceId;
use Gemvc\Mesh\Contracts\Identity\KeyId;
use Gemvc\Mesh\Contracts\Identity\MembershipCredential;
use Gemvc\Mesh\Contracts\Identity\NetworkId;
use Gemvc\Mesh\Contracts\Identity\RenewalRequest;
use Gemvc\Mesh\Contracts\Identity\ServiceId;
use Gemvc\Mesh\Contracts\Identity\TrustAnchor;
use Gemvc\Mesh\Contracts\Node\CapabilitySet;
use Gemvc\Mesh\Contracts\Security\MembershipState;
use Gemvc\Mesh\Contracts\Security\Signature;
use Gemvc\Mesh\Contracts\Security\SignedDocument;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;
use Gemvc\Mesh\Identity\Clock\InstantClock;
use Gemvc\Mesh\Identity\Crypto\RsaPrivateKey;
use Gemvc\Mesh\Identity\Crypto\RsaPublicKey;
use Gemvc\Mesh\Identity\Crypto\Rs256;
use Gemvc\Mesh\Identity\Jws\Rs256SignatureVerifier;
use Gemvc\Mesh\Identity\Jws\Rs256Signer;
use Gemvc\Mesh\Identity\Membership\CanonicalMembership;
use Gemvc\Mesh\Identity\Membership\MembershipAssessor;
use Gemvc\Mesh\Identity\Trust\Rs256TrustAnchors;

/**
 * Issues and renews membership only after proof of possession and an operator decision.
 *
 * The returned {@see EnrollmentResult} is the signed membership. This class does not
 * keep a last result. The private key used to sign the challenge never enters
 * {@see enroll()} or {@see renew()}.
 */
final class Rs256Enrollment implements Enrollment
{
    public function __construct(
        private readonly RsaPrivateKey $issuerKey,
        private readonly TrustAnchor $issuer,
        private readonly EnrollmentAuthorizer $authorizer,
        private readonly ChallengeStore $challenges,
        private readonly MembershipDirectory $issued,
        private readonly NetworkRevocationSource $revocations,
        private readonly InstantClock $clock,
        private readonly int $membershipLifetimeSeconds,
    ) {
        if ($this->issuer->algorithm !== Rs256::NAME) {
            throw new \InvalidArgumentException('Enrollment issuer must use RS256.');
        }
        if ($this->membershipLifetimeSeconds < 1 || $this->membershipLifetimeSeconds > 31622400) {
            throw new \InvalidArgumentException('Membership lifetime is outside the allowed range.');
        }
        RsaPublicKey::fromPem($this->issuer->publicKey->value);
    }

    public function issueChallenge(
        NetworkId $networkId,
        ServiceId $serviceId,
        InstanceId $instanceId,
        KeyId $memberKeyId,
    ): string {
        return $this->challenges->issue(
            EnrollmentChallenge::ENROLL,
            $networkId,
            $serviceId,
            $instanceId,
            $memberKeyId,
            $this->whole($this->clock->now()),
            null,
        );
    }

    public function issueRenewalChallenge(CredentialId $credentialId): string
    {
        $stored = $this->issued->findByCredential($credentialId);
        if ($stored === null) {
            throw new MembershipRejected('Membership credential is unknown.');
        }
        $now = $this->whole($this->clock->now());
        $this->requireActive($stored, $now);
        $current = $stored->credential;

        return $this->challenges->issue(
            EnrollmentChallenge::RENEW,
            $current->networkId,
            $current->serviceId,
            $current->instanceId,
            $current->publicKeyId,
            $now,
            $current->credentialId,
        );
    }

    public function enroll(EnrollmentRequest $request, Signature $proofOfPossession): EnrollmentResult
    {
        $now = $this->whole($this->clock->now());
        $memberKey = RsaPublicKey::fromPem($request->publicKey->value);
        $boundId = MemberKeyId::fromPublicKey($memberKey);
        if ($request->publicKeyId->value !== $boundId->value) {
            throw new MembershipRejected('Member key id is not the fingerprint of the presented public key.');
        }
        if ($boundId->value === $this->issuer->keyId->value || $memberKey->pem() === $this->issuerPublicPem()) {
            throw new MembershipRejected('The member key must be independent of the issuer key.');
        }
        $this->consume(
            $request->challenge,
            EnrollmentChallenge::ENROLL,
            $request->networkId,
            $request->serviceId,
            $request->instanceId,
            $boundId,
            $now,
            null,
        );
        $this->verifyPossession($request->challenge, $proofOfPossession, $boundId, $memberKey->pem());
        try {
            $capabilities = CapabilitySet::authorized($this->authorizer->grant($request));
        } catch (InvalidContractException $exception) {
            throw new MembershipRejected('Authorized capabilities were rejected.', 0, $exception);
        }
        $credential = new MembershipCredential(
            new CredentialId(bin2hex(random_bytes(16))),
            $request->networkId,
            $request->serviceId,
            $request->instanceId,
            $boundId,
            $this->issuer->keyId,
            $capabilities,
            $now,
            $this->plus($now, $this->membershipLifetimeSeconds),
        );

        return $this->issueSigned($credential, $memberKey->pem());
    }

    public function renew(RenewalRequest $request, Signature $proofOfPossession): EnrollmentResult
    {
        $now = $this->whole($this->clock->now());
        $stored = $this->issued->findByCredential($request->credentialId);
        if ($stored === null) {
            throw new MembershipRejected('Membership credential is unknown.');
        }
        $current = $stored->credential;
        $this->consume(
            $request->challenge,
            EnrollmentChallenge::RENEW,
            $current->networkId,
            $current->serviceId,
            $current->instanceId,
            $current->publicKeyId,
            $now,
            $current->credentialId,
        );
        $this->verifyPossession($request->challenge, $proofOfPossession, $current->publicKeyId, $stored->publicPem);
        $this->requireActive($stored, $now);
        $this->authorizer->permitRenewal($current);
        if ($request->requestedNotAfter->instant->format('u') !== '000000') {
            throw new MembershipRejected('Renewal notAfter must be a whole UTC second.');
        }
        $notAfter = $this->whole($request->requestedNotAfter);
        if (!$notAfter->isAfter($now)) {
            throw new MembershipRejected('Renewal notAfter must be later than the current time.');
        }
        if ($notAfter->isAfter($this->plus($now, $this->membershipLifetimeSeconds))) {
            throw new MembershipRejected('Renewal notAfter exceeds the authority lifetime.');
        }
        $renewed = new MembershipCredential(
            new CredentialId(bin2hex(random_bytes(16))),
            $current->networkId,
            $current->serviceId,
            $current->instanceId,
            $current->publicKeyId,
            $this->issuer->keyId,
            $current->authorizedCapabilities,
            $now,
            $notAfter,
        );

        return $this->issueSigned($renewed, $stored->publicPem);
    }

    private function issueSigned(MembershipCredential $credential, string $publicPem): EnrollmentResult
    {
        $payload = CanonicalMembership::encode($credential);
        if (preg_match('/PRIVATE[ ]KEY/i', $payload) === 1) {
            throw new MembershipRejected('Membership payload must not contain a private key.');
        }
        $signature = (new Rs256Signer($this->issuer->keyId, $this->issuerKey))->sign($payload, $this->issuer->keyId);
        $document = new SignedDocument($payload, $signature, 1);
        if (CanonicalMembership::encode($credential) !== $document->payloadJson) {
            throw new MembershipRejected('Signed payload does not match the membership credential.');
        }
        $this->issued->save($credential, $document, $publicPem);
        $result = new EnrollmentResult($credential, $document);
        if (CanonicalMembership::encode($result->credential) !== $result->document->payloadJson) {
            throw new MembershipRejected('Signed payload does not match the membership credential.');
        }

        return $result;
    }

    private function consume(
        string $token,
        string $purpose,
        NetworkId $networkId,
        ServiceId $serviceId,
        InstanceId $instanceId,
        KeyId $memberKeyId,
        UtcTimestamp $now,
        ?CredentialId $credentialId,
    ): void {
        try {
            $this->challenges->consume($token, $purpose, $networkId, $serviceId, $instanceId, $memberKeyId, $now, $credentialId);
        } catch (ReplayRejectedException $exception) {
            throw new MembershipRejected('Enrollment challenge was already consumed.', 0, $exception);
        }
    }

    private function verifyPossession(string $challenge, Signature $proof, KeyId $memberKeyId, string $publicPem): void
    {
        if ($proof->algorithm !== Rs256::NAME || $proof->keyId->value !== $memberKeyId->value) {
            throw new MembershipRejected('Proof of possession does not match the member key.');
        }
        try {
            (new Rs256SignatureVerifier())->verify(
                new SignedDocument($challenge, $proof, 1),
                Rs256TrustAnchors::create($memberKeyId, $publicPem),
            );
        } catch (InvalidContractException | MembershipRejected $exception) {
            throw new MembershipRejected('Proof of possession is not valid.', 0, $exception);
        }
    }

    private function requireActive(StoredMembership $stored, UtcTimestamp $now): void
    {
        $scoped = $this->revocations->observe($stored->credential, $now);
        if ($scoped->networkId->value !== $stored->credential->networkId->value) {
            throw new MembershipRejected('Revocation information is not scoped to this network.');
        }
        $assessment = (new MembershipAssessor())->assess(
            $stored->document,
            $this->issuer,
            $stored->credential->networkId,
            $now,
            $scoped->observation,
        );
        if ($assessment->state !== MembershipState::Active || !$assessment->credential instanceof MembershipCredential) {
            throw new MembershipRejected('Membership cannot be renewed in state ' . $assessment->state->value . '.');
        }
    }

    private function issuerPublicPem(): string
    {
        return RsaPublicKey::fromPem($this->issuer->publicKey->value)->pem();
    }

    private function whole(UtcTimestamp $time): UtcTimestamp
    {
        return UtcTimestamp::parse($time->instant->format('Y-m-d\TH:i:s\Z'));
    }

    private function plus(UtcTimestamp $time, int $seconds): UtcTimestamp
    {
        return UtcTimestamp::parse(
            $time->instant->setTimestamp($time->instant->getTimestamp() + $seconds)->format('Y-m-d\TH:i:s\Z')
        );
    }
}

<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Workload;

use Gemvc\Mesh\Contracts\Identity\MembershipCredential;
use Gemvc\Mesh\Contracts\Identity\ServiceId;
use Gemvc\Mesh\Contracts\Security\UnverifiedMaterial;
use Gemvc\Mesh\Contracts\Support\UtcTimestamp;
use Gemvc\Mesh\Identity\Crypto\Base64Url;
use Gemvc\Mesh\Identity\Crypto\RsaPrivateKey;
use Gemvc\Mesh\Identity\Crypto\Rs256;

/**
 * Compact RS256 JWS (RFC 7515) for one workload call.
 *
 * Wire form: `BASE64URL(header).BASE64URL(payload).BASE64URL(signature)`.
 * Header: `{"alg":"RS256","kid":"<member-key-id>"}`.
 * OpenSSL performs RSASSA-PKCS1-v1_5 with SHA-256. The private key stays with the caller.
 *
 * Payload members, in order: `aud`, optional `bnd`, `dst`, `exp`, `iat`, `ins`, `jti`, `net`, `sub`, `svc`.
 * `bnd` is present only when a request binding is supplied. It is compared exactly.
 */
final class WorkloadProof
{
    public const SCHEME = 'gemvc-workload-rs256';

    /** Longest accepted `exp - iat`, in whole seconds. The verifier enforces this independently. */
    public const MAX_LIFETIME_SECONDS = 3600;

    public static function sign(
        RsaPrivateKey $memberKey,
        MembershipCredential $credential,
        string $audience,
        ServiceId $destination,
        UtcTimestamp $issuedAt,
        int $ttlSeconds,
        string $nonce,
        ?string $requestBinding,
    ): UnverifiedMaterial {
        if ($audience === '' || strlen($audience) > 256) {
            throw new \InvalidArgumentException('Workload audience must be 1 to 256 characters.');
        }
        if ($ttlSeconds < 1 || $ttlSeconds > self::MAX_LIFETIME_SECONDS) {
            throw new \InvalidArgumentException('Workload proof lifetime must be 1 to ' . self::MAX_LIFETIME_SECONDS . ' seconds.');
        }
        if (preg_match('/^[A-Za-z0-9_-]{16,128}$/', $nonce) !== 1) {
            throw new \InvalidArgumentException('Workload nonce is invalid.');
        }
        if ($requestBinding !== null && ($requestBinding === '' || strlen($requestBinding) > 512)) {
            throw new \InvalidArgumentException('Request binding, when set, must be 1 to 512 characters.');
        }
        $iat = UtcTimestamp::parse($issuedAt->instant->format('Y-m-d\TH:i:s\Z'))->instant->getTimestamp();
        $exp = $iat + $ttlSeconds;
        $common = [
            'aud' => $audience,
            'dst' => $destination->value,
            'exp' => $exp,
            'iat' => $iat,
            'ins' => $credential->instanceId->value,
            'jti' => $nonce,
            'net' => $credential->networkId->value,
            'sub' => $credential->credentialId->value,
            'svc' => $credential->serviceId->value,
        ];
        if ($requestBinding === null) {
            $claims = $common;
        } else {
            $claims = [
                'aud' => $audience,
                'bnd' => $requestBinding,
                'dst' => $destination->value,
                'exp' => $exp,
                'iat' => $iat,
                'ins' => $credential->instanceId->value,
                'jti' => $nonce,
                'net' => $credential->networkId->value,
                'sub' => $credential->credentialId->value,
                'svc' => $credential->serviceId->value,
            ];
        }
        $payloadJson = json_encode($claims, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        $headerJson = json_encode(
            ['alg' => Rs256::NAME, 'kid' => $credential->publicKeyId->value],
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES
        );
        $header = Base64Url::encode($headerJson);
        $payload = Base64Url::encode($payloadJson);
        $signingInput = $header . '.' . $payload;

        return new UnverifiedMaterial(
            self::SCHEME,
            $signingInput . '.' . Base64Url::encode($memberKey->signSha256($signingInput)),
        );
    }
}

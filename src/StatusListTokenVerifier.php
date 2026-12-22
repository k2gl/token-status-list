<?php

declare(strict_types=1);

namespace K2gl\TokenStatusList;

use InvalidArgumentException;
use K2gl\Dsse\Verifier;
use K2gl\TokenStatusList\Exception\InvalidStatusListTokenException;
use K2gl\TokenStatusList\Internal\JwtParts;
use stdClass;

/**
 * Validates a Status List Token in JWT format (Section 5.1, Section 8.3 steps
 * 3–5): `typ`, an allow-listed `alg`, the signature, the required claims and
 * the time window. Fail-closed — anything unexpected is rejected.
 *
 * ```php
 * $token = (new StatusListTokenVerifier)->verify($compact, $issuerKey, expectedUri: $reference->uri);
 * $token->status($reference)->isValid();
 * ```
 */
final class StatusListTokenVerifier
{
    public const TYPE = 'statuslist+jwt';

    public const DEFAULT_ALGORITHMS = ['ES256', 'ES384', 'ES512', 'EdDSA', 'RS256', 'RS384', 'RS512'];

    /**
     * @param list<string> $allowedAlgorithms JOSE `alg` values accepted in the header
     * @param int|null $clock unix time to validate against; null for the system clock
     * @param int $clockLeewaySeconds tolerance for `iat`/`exp` against clock skew
     * @param int $maxListBytes decompressed Status List size limit
     * @param int|null $maxAgeSeconds maximum age of a current token, measured from signed iat
     */
    public function __construct(
        private readonly array $allowedAlgorithms = self::DEFAULT_ALGORITHMS,
        private readonly ?int $clock = null,
        private readonly int $clockLeewaySeconds = 0,
        private readonly int $maxListBytes = StatusList::DEFAULT_MAX_BYTES,
        private readonly ?int $maxAgeSeconds = null,
    ) {
        if ($clockLeewaySeconds < 0 || $maxListBytes < 1 || ($maxAgeSeconds !== null && $maxAgeSeconds < 1)) {
            throw new InvalidArgumentException('Invalid status list verification limits.');
        }
    }

    /**
     * @param Verifier|KeyResolver $key the issuer's key, or how to find it
     * @param string|null $expectedUri the `uri` from the Referenced Token; `sub` must equal it
     * @param int|null $at historical validation time, requiring both iat and exp
     */
    public function verify(string $compact, Verifier|KeyResolver $key, ?string $expectedUri = null, ?int $at = null): StatusListToken
    {
        $jwt = JwtParts::parse($compact);
        $header = $jwt->header();
        $this->assertHeader($header);
        $payload = $jwt->payload();
        $signature = $jwt->signature();

        $subject = $payload->sub ?? null;

        if (! is_string($subject) || $subject === '') {
            throw new InvalidStatusListTokenException('The Status List Token has no "sub" claim.');
        }

        if ($expectedUri !== null && $subject !== $expectedUri) {
            throw new InvalidStatusListTokenException(sprintf(
                'The Status List Token subject "%s" does not match the referenced URI "%s".',
                $subject,
                $expectedUri,
            ));
        }

        $verifier = $key instanceof KeyResolver ? $key->resolve($header, $payload) : $key;

        if (! $verifier->verify($jwt->signingInput(), $signature)) {
            throw new InvalidStatusListTokenException('The Status List Token signature is invalid.');
        }

        $issuedAt = $payload->iat ?? null;

        if (! is_int($issuedAt)) {
            throw new InvalidStatusListTokenException('The Status List Token has no integer "iat" claim.');
        }

        $expiresAt = $payload->exp ?? null;

        if (property_exists($payload, 'exp') && ! is_int($expiresAt)) {
            throw new InvalidStatusListTokenException('The Status List Token "exp" claim must be an integer.');
        }

        $ttl = $payload->ttl ?? null;

        if (property_exists($payload, 'ttl')
            && ((! is_int($ttl) && ! is_float($ttl)) || $ttl <= 0
                || (is_float($ttl) && (! is_finite($ttl) || $ttl >= PHP_INT_MAX)))) {
            throw new InvalidStatusListTokenException('The Status List Token "ttl" claim must be a positive number.');
        }

        $this->assertTimeWindow($issuedAt, $expiresAt, $at);
        $statusList = $payload->status_list ?? null;

        if (! $statusList instanceof stdClass) {
            throw new InvalidStatusListTokenException('The Status List Token has no "status_list" claim.');
        }

        return new StatusListToken(
            compact: $compact,
            header: $header,
            payload: $payload,
            subject: $subject,
            issuedAt: $issuedAt,
            expiresAt: $expiresAt,
            ttl: $ttl === null ? null : (int) $ttl,
            statusList: StatusList::fromArray($statusList, $this->maxListBytes),
        );
    }

    /** The unix time this verifier validates against. */
    public function now(): int
    {
        return $this->clock ?? time();
    }

    private function assertHeader(stdClass $header): void
    {
        $type = $header->typ ?? null;

        // RFC 7515 Section 4.1.9: `typ` is compared case-insensitively and the
        // "application/" prefix may be omitted.
        if (! is_string($type) || strtolower(preg_replace('#^application/#i', '', $type) ?? '') !== self::TYPE) {
            throw new InvalidStatusListTokenException(sprintf('The Status List Token "typ" header must be "%s".', self::TYPE));
        }

        $algorithm = $header->alg ?? null;

        if (! is_string($algorithm) || ! in_array($algorithm, $this->allowedAlgorithms, true)) {
            throw new InvalidStatusListTokenException(sprintf(
                'The Status List Token algorithm "%s" is not allowed (allowed: %s).',
                is_string($algorithm) ? $algorithm : '',
                implode(', ', $this->allowedAlgorithms),
            ));
        }

        // RFC 7515 Section 4.1.11: a JWS with critical extensions we do not
        // understand is invalid — and this package understands none.
        if (property_exists($header, 'crit') || (property_exists($header, 'b64') && $header->b64 !== true)) {
            throw new InvalidStatusListTokenException('The Status List Token uses a critical header extension.');
        }
    }

    private function assertTimeWindow(int $issuedAt, ?int $expiresAt, ?int $at): void
    {
        if ($expiresAt !== null && $expiresAt <= $issuedAt) {
            throw new InvalidStatusListTokenException('The Status List Token expires before or at issuance.');
        }

        if ($at !== null) {
            if ($expiresAt === null || $issuedAt > $at || $expiresAt <= $at) {
                throw new InvalidStatusListTokenException(sprintf(
                    'The Status List Token served for time %d was not valid then (iat %d, exp %s).',
                    $at,
                    $issuedAt,
                    $expiresAt ?? 'none',
                ));
            }

            return;
        }

        $now = $this->now();

        if ($issuedAt > $now + $this->clockLeewaySeconds) {
            throw new InvalidStatusListTokenException('The Status List Token is issued in the future.');
        }

        if ($this->maxAgeSeconds !== null && $now - $issuedAt >= $this->maxAgeSeconds) {
            throw new InvalidStatusListTokenException('The Status List Token exceeds the configured maximum age.');
        }

        if ($expiresAt !== null && $expiresAt + $this->clockLeewaySeconds <= $now) {
            throw new InvalidStatusListTokenException('The Status List Token has expired.');
        }
    }
}

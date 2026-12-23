<?php

declare(strict_types=1);

namespace K2gl\TokenStatusList;

use InvalidArgumentException;
use JsonException;
use K2gl\Dsse\Verifier;
use K2gl\TokenStatusList\Exception\StatusListFetchFailed;
use K2gl\TokenStatusList\Exception\TokenStatusListException;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\SimpleCache\CacheInterface;
use Psr\SimpleCache\CacheException;
use stdClass;
use Throwable;

/**
 * Fetches Status List Tokens over HTTP (Section 8.1–8.2) and answers the
 * question a Relying Party actually has: what is the status of this
 * Referenced Token (Section 8.3)?
 *
 * ```php
 * $resolver = new StatusListResolver(
 *     httpClient: $psr18Client,
 *     requestFactory: $psr17RequestFactory,
 *     key: $issuerKey,
 *     allowedUris: ['https://example.com/statuslists/1'],
 *     cache: $psr16Cache,
 * );
 * $status = $resolver->check(StatusReference::fromClaim($payload->status));
 * ```
 *
 * With a PSR-16 cache, fetched tokens are reused for `ttl` seconds (bounded
 * by `exp`) as Section 13.7 recommends; every cached copy is verified again
 * before use.
 */
final class StatusListResolver
{
    public const MEDIA_TYPE = 'application/statuslist+jwt';

    public const AGGREGATION_MEDIA_TYPE = 'application/json';

    /**
     * @param list<string> $allowedUris trusted HTTPS list, aggregation and redirect URLs
     * @param int $maxResponseBytes maximum JWT response size before decoding
     */
    public function __construct(
        private readonly ClientInterface $httpClient,
        private readonly RequestFactoryInterface $requestFactory,
        private readonly Verifier|KeyResolver $key,
        private readonly array $allowedUris,
        private readonly StatusListTokenVerifier $verifier = new StatusListTokenVerifier,
        private readonly ?CacheInterface $cache = null,
        private readonly int $maxRedirects = 3,
        private readonly int $maxResponseBytes = 32 * 1024 * 1024,
    ) {
        if ($allowedUris === [] || $maxRedirects < 0 || $maxResponseBytes < 1) {
            throw new InvalidArgumentException('Configure trusted status list URLs and positive response limits.');
        }

        foreach ($allowedUris as $uri) {
            if (! self::isHttpsUrl($uri)) {
                throw new InvalidArgumentException(sprintf('Invalid trusted HTTPS status list URL "%s".', $uri));
            }
        }
    }

    /** Section 8.3 steps 2–7: resolve the referenced token and read the status at its index. */
    public function check(StatusReference $reference): Status
    {
        return $this->fetch($reference->uri)->status($reference);
    }

    /**
     * Fetch and verify the Status List Token at $uri.
     *
     * @param int|null $at unix time for historical resolution (Section 8.4):
     *     the token must have been valid at that moment; the cache is bypassed
     */
    public function fetch(string $uri, ?int $at = null): StatusListToken
    {
        $this->assertAllowed($uri);

        if ($at !== null) {
            return $this->fetchAt($uri, $at);
        }

        $cached = $this->cachedToken($uri);

        if ($cached !== null) {
            return $cached;
        }

        $token = $this->verifier->verify($this->request($uri), $this->key, expectedUri: $uri);
        $this->remember($uri, $token);

        return $token;
    }

    /**
     * Check a reference using a fresh, re-verified cached token. This method
     * never fetches a status list over HTTP. A KeyResolver used offline must
     * also resolve its signing keys locally.
     */
    public function checkCached(StatusReference $reference): Status
    {
        $this->assertAllowed($reference->uri);

        return $this->requireCachedToken($reference->uri)->status($reference);
    }

    /**
     * Read a Status List Aggregation (Section 9). Its entries are identifiers
     * only; they must still pass the configured URL and signature policies.
     *
     * @return list<string>
     */
    public function fetchAggregation(string $uri, int $maxLists = 100): array
    {
        if ($maxLists < 1) {
            throw new InvalidArgumentException('The maximum number of status lists must be positive.');
        }

        $this->assertAllowed($uri);

        try {
            $document = json_decode($this->request($uri, self::AGGREGATION_MEDIA_TYPE), flags: JSON_THROW_ON_ERROR);
        } catch (JsonException $e) {
            throw new StatusListFetchFailed('Invalid Status List Aggregation JSON.', previous: $e);
        }

        $uris = $document instanceof stdClass ? ($document->status_lists ?? null) : null;

        if (! is_array($uris) || ! array_is_list($uris) || $uris === []) {
            throw new StatusListFetchFailed('A Status List Aggregation must contain a non-empty status_lists array.');
        }

        if (count($uris) > $maxLists) {
            throw new StatusListFetchFailed('The Status List Aggregation exceeds the configured list count limit.');
        }

        foreach ($uris as $listUri) {
            if (! is_string($listUri) || preg_match('/^[A-Za-z][A-Za-z0-9+.-]*:\S+$/D', $listUri) !== 1) {
                throw new StatusListFetchFailed('Every Status List Aggregation entry must be a URI.');
            }
        }

        return array_values(array_unique($uris));
    }

    /**
     * Fetch and cache the authorized lists in the aggregation. A failure
     * for an individual list does not prevent the other lists from being
     * processed (Section 9). Offline checks require a fresh cached copy.
     */
    public function prefetch(string $aggregationUri, int $maxLists = 100): StatusListPrefetchResult
    {
        if ($this->cache === null) {
            throw new InvalidArgumentException('Status List prefetch requires a PSR-16 cache.');
        }

        $cached = [];
        $failures = [];

        foreach ($this->fetchAggregation($aggregationUri, $maxLists) as $uri) {
            try {
                $this->fetch($uri);
                $this->requireCachedToken($uri);
                $cached[] = $uri;
            } catch (TokenStatusListException|CacheException $e) {
                $failures[$uri] = $e->getMessage();
            }
        }

        return new StatusListPrefetchResult($cached, $failures);
    }

    private function requireCachedToken(string $uri): StatusListToken
    {
        try {
            $token = $this->cachedToken($uri);
        } catch (CacheException $e) {
            throw new StatusListFetchFailed('Reading the cached Status List Token failed.', previous: $e);
        }

        return $token ?? throw new StatusListFetchFailed(sprintf('No fresh verified cached Status List Token for "%s".', $uri));
    }

    private function fetchAt(string $uri, int $at): StatusListToken
    {
        $query = parse_url($uri, PHP_URL_QUERY);

        if (is_string($query)) {
            foreach (explode('&', $query) as $parameter) {
                if (urldecode(explode('=', $parameter, 2)[0]) === 'time') {
                    throw new StatusListFetchFailed('The status list URL already contains a time parameter.');
                }
            }
        }

        $historicalUri = $uri . (str_contains($uri, '?') ? '&' : '?') . 'time=' . $at;

        return $this->verifier->verify(
            compact: $this->request($historicalUri),
            key: $this->key,
            expectedUri: $uri,
            at: $at,
        );
    }

    private static function isHttpsUrl(string $uri): bool
    {
        $parts = parse_url($uri);

        return filter_var($uri, FILTER_VALIDATE_URL) !== false
            && $parts !== false
            && strtolower($parts['scheme'] ?? '') === 'https'
            && isset($parts['host'])
            && ! array_key_exists('user', $parts)
            && ! array_key_exists('pass', $parts)
            && ! array_key_exists('fragment', $parts);
    }

    private function assertAllowed(string $uri): void
    {
        if (! in_array($uri, $this->allowedUris, true)) {
            throw new StatusListFetchFailed(sprintf('The status list URL "%s" is not trusted.', $uri));
        }
    }

    private function request(string $uri, string $mediaType = self::MEDIA_TYPE): string
    {
        $location = $uri;

        for ($hop = 0; ; $hop++) {
            $response = $this->send($location, $mediaType);
            $status = $response->getStatusCode();

            if ($status >= 200 && $status < 300) {
                break;
            }

            if ($status >= 300 && $status < 400 && $response->hasHeader('Location')) {
                if ($hop >= $this->maxRedirects) {
                    throw new StatusListFetchFailed(sprintf('Fetching %s exceeded %d redirects.', $uri, $this->maxRedirects));
                }

                $location = $response->getHeaderLine('Location');
                $this->assertAllowed($location);

                continue;
            }

            throw new StatusListFetchFailed(sprintf('Fetching %s failed: HTTP %d.', $location, $status));
        }

        $contentType = strtolower(trim(explode(';', $response->getHeaderLine('Content-Type'))[0]));

        if ($contentType !== $mediaType) {
            throw new StatusListFetchFailed(sprintf(
                'Expected %s from %s, got "%s".',
                $mediaType,
                $location,
                $response->getHeaderLine('Content-Type'),
            ));
        }

        $responseName = $mediaType === self::MEDIA_TYPE ? 'Status List Token' : 'Status List Aggregation';
        $body = $response->getBody();
        $size = $body->getSize();

        if ($size !== null && $size > $this->maxResponseBytes) {
            throw new StatusListFetchFailed(sprintf('The %s response exceeds the configured size limit.', $responseName));
        }

        $compact = '';

        try {
            if ($body->isSeekable()) {
                $body->rewind();
            }

            while (true) {
                $chunk = $body->read(8192);

                $compact .= $chunk;

                if (strlen($compact) > $this->maxResponseBytes) {
                    throw new StatusListFetchFailed(sprintf('The %s response exceeds the configured size limit.', $responseName));
                }

                if ($body->eof()) {
                    break;
                }

                if ($chunk === '') {
                    throw new StatusListFetchFailed(sprintf('The %s response stream stopped before EOF.', $responseName));
                }
            }
        } catch (StatusListFetchFailed $e) {
            throw $e;
        } catch (Throwable $e) {
            throw new StatusListFetchFailed(sprintf('Reading the %s response failed.', $responseName), previous: $e);
        }

        return trim($compact);
    }

    private function send(string $uri, string $mediaType): ResponseInterface
    {
        try {
            $request = $this->requestFactory->createRequest('GET', $uri)->withHeader('Accept', $mediaType);

            return $this->httpClient->sendRequest($request);
        } catch (Throwable $e) {
            throw new StatusListFetchFailed(sprintf('Fetching %s failed: %s', $uri, $e->getMessage()), previous: $e);
        }
    }

    private function cachedToken(string $uri): ?StatusListToken
    {
        if ($this->cache === null) {
            return null;
        }

        $entry = $this->cache->get(self::cacheKey($uri));
        $now = $this->verifier->now();

        if (! is_array($entry)
            || ! is_string($entry['compact'] ?? null)
            || ! is_int($entry['fetchedAt'] ?? null)
            || $entry['fetchedAt'] > $now
            || strlen($entry['compact']) > $this->maxResponseBytes) {
            return null;
        }

        // Recheck signature, subject, age and freshness even on cache hits.
        try {
            $token = $this->verifier->verify($entry['compact'], $this->key, expectedUri: $uri);
            $freshUntil = $token->freshUntil($entry['fetchedAt']);

            return $freshUntil !== null && $freshUntil > $now ? $token : null;
        } catch (TokenStatusListException) {
            return null;
        }
    }

    private function remember(string $uri, StatusListToken $token): void
    {
        if ($this->cache === null) {
            return;
        }

        $now = $this->verifier->now();
        $freshUntil = $token->freshUntil($now);

        if ($freshUntil === null || $freshUntil <= $now) {
            return;
        }

        $this->cache->set(
            self::cacheKey($uri),
            ['compact' => $token->toCompact(), 'fetchedAt' => $now],
            (int) min(PHP_INT_MAX, $freshUntil - $now),
        );
    }

    private static function cacheKey(string $uri): string
    {
        return hash('sha256', 'k2gl_tsl_' . $uri);
    }
}

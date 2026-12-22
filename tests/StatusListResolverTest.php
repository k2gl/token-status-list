<?php

declare(strict_types=1);

namespace K2gl\TokenStatusList\Tests;

use InvalidArgumentException;
use K2gl\TokenStatusList\Exception\InvalidStatusListException;
use K2gl\TokenStatusList\Exception\InvalidStatusListTokenException;
use K2gl\TokenStatusList\Exception\StatusListFetchFailed;
use K2gl\TokenStatusList\StatusListResolver;
use K2gl\TokenStatusList\StatusListTokenVerifier;
use K2gl\TokenStatusList\StatusReference;
use K2gl\TokenStatusList\Tests\Support\ArrayCache;
use K2gl\TokenStatusList\Tests\Support\FakeHttpClient;
use K2gl\TokenStatusList\Tests\Support\TokenStatusListTestCase;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\Response;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use Psr\Http\Message\StreamInterface;
use RuntimeException;

use function K2gl\PHPUnitFluentAssertions\fact;

#[CoversClass(StatusListResolver::class)]
final class StatusListResolverTest extends TokenStatusListTestCase
{
    public function testChecksTheStatusOfAReferencedToken(): void
    {
        // arrange
        $http = new FakeHttpClient([self::LIST_URI => FakeHttpClient::statusListResponse(self::issueToken())]);
        $resolver = self::resolver($http);

        // act
        $revoked = $resolver->check(new StatusReference(self::LIST_URI, 0));
        $fine = $resolver->check(new StatusReference(self::LIST_URI, 1));

        // assert: statuses
        fact($revoked->isInvalid())->true();
        fact($fine->isValid())->true();

        // assert: the request negotiates the JWT media type
        fact($http->requests()[0]->getMethod())->is('GET');
        fact($http->requests()[0]->getHeaderLine('Accept'))->is('application/statuslist+jwt');
    }

    public function testFetchReturnsTheVerifiedToken(): void
    {
        // arrange
        $resolver = self::resolver(new FakeHttpClient([
            self::LIST_URI => FakeHttpClient::statusListResponse(self::issueToken(), 'application/statuslist+jwt; charset=utf-8'),
        ]));

        // act
        $token = $resolver->fetch(self::LIST_URI);

        // assert
        fact($token->subject())->is(self::LIST_URI);
        fact($token->statusList()->count())->is(16);
    }

    public function testFollowsRedirects(): void
    {
        // arrange
        $http = new FakeHttpClient([
            self::LIST_URI => new Response(302, ['Location' => 'https://cdn.example.com/statuslists/1']),
            'https://cdn.example.com/statuslists/1' => FakeHttpClient::statusListResponse(self::issueToken()),
        ]);

        // act
        $token = self::resolver($http, allowedUris: [self::LIST_URI, 'https://cdn.example.com/statuslists/1'])->fetch(self::LIST_URI);

        // assert: the token still names the original URI
        fact($token->subject())->is(self::LIST_URI);
        fact($http->requests())->count(2);
    }

    public function testGivesUpAfterTooManyRedirects(): void
    {
        // arrange
        $http = new FakeHttpClient([
            self::LIST_URI => new Response(301, ['Location' => 'https://example.com/a']),
            'https://example.com/a' => new Response(301, ['Location' => 'https://example.com/b']),
            'https://example.com/b' => new Response(301, ['Location' => 'https://example.com/c']),
        ]);
        $resolver = new StatusListResolver(
            httpClient: $http,
            requestFactory: new Psr17Factory,
            key: self::localVerifier(),
            verifier: new StatusListTokenVerifier(clock: self::CLOCK),
            allowedUris: [self::LIST_URI, 'https://example.com/a', 'https://example.com/b', 'https://example.com/c'],
            maxRedirects: 2,
        );

        // act + assert
        fact(fn () => $resolver->fetch(self::LIST_URI))->throws(StatusListFetchFailed::class, 'exceeded 2 redirects');
    }

    public function testRejectsANonSuccessResponse(): void
    {
        // arrange
        $resolver = self::resolver(new FakeHttpClient([self::LIST_URI => new Response(404)]));

        // act + assert
        fact(fn () => $resolver->fetch(self::LIST_URI))->throws(StatusListFetchFailed::class, 'HTTP 404');
    }

    public function testRejectsAnUnexpectedContentType(): void
    {
        // arrange
        $resolver = self::resolver(new FakeHttpClient([
            self::LIST_URI => FakeHttpClient::statusListResponse(self::issueToken(), 'text/plain'),
        ]));

        // act + assert
        fact(fn () => $resolver->fetch(self::LIST_URI))
            ->throws(StatusListFetchFailed::class, 'Expected application/statuslist+jwt from https://example.com/statuslists/1, got "text/plain"');
    }

    public function testWrapsTransportFailures(): void
    {
        // arrange
        $resolver = self::resolver(new FakeHttpClient([self::LIST_URI => new RuntimeException('connection refused')]));

        // act + assert
        fact(fn () => $resolver->fetch(self::LIST_URI))->throws(StatusListFetchFailed::class, 'connection refused');
    }

    public function testRejectsATokenIssuedForAnotherUri(): void
    {
        // arrange: the host serves a token whose sub is a different list
        $resolver = self::resolver(new FakeHttpClient([
            self::LIST_URI => FakeHttpClient::statusListResponse(self::issueToken(uri: 'https://example.com/statuslists/2')),
        ]));

        // act + assert
        fact(fn () => $resolver->check(new StatusReference(self::LIST_URI, 0)))
            ->throws(InvalidStatusListTokenException::class, 'does not match the referenced URI');
    }

    public function testRejectsAnIndexOutsideTheList(): void
    {
        // arrange
        $resolver = self::resolver(new FakeHttpClient([self::LIST_URI => FakeHttpClient::statusListResponse(self::issueToken())]));

        // act + assert
        fact(fn () => $resolver->check(new StatusReference(self::LIST_URI, 16)))
            ->throws(InvalidStatusListException::class, 'Index 16 is outside');
    }

    public function testReusesACachedTokenWhileItIsFresh(): void
    {
        // arrange
        $http = new FakeHttpClient([self::LIST_URI => FakeHttpClient::statusListResponse(self::issueToken())]);
        $cache = new ArrayCache;
        $resolver = self::resolver($http, $cache);

        // act
        $resolver->check(new StatusReference(self::LIST_URI, 0));
        $resolver->check(new StatusReference(self::LIST_URI, 1));

        // assert: one fetch, one cache entry
        fact($http->requests())->count(1);
        fact($cache->values)->count(1);

        // assert: cached for ttl (43200 s), which is earlier than exp
        fact(array_values($cache->ttls)[0])->is(43200);
    }

    public function testCachesForTheRemainingLifetimeWhenExpiryComesFirst(): void
    {
        // arrange: no ttl, exp 600 s after the verifier clock
        $cache = new ArrayCache;
        $resolver = self::resolver(
            new FakeHttpClient([self::LIST_URI => FakeHttpClient::statusListResponse(self::issueToken(expiresAt: self::CLOCK + 600, ttl: null))]),
            $cache,
        );

        // act
        $resolver->fetch(self::LIST_URI);

        // assert
        fact(array_values($cache->ttls)[0])->is(600);
    }

    public function testDoesNotCacheATokenWithoutTtlOrExpiry(): void
    {
        // arrange
        $cache = new ArrayCache;
        $resolver = self::resolver(
            new FakeHttpClient([self::LIST_URI => FakeHttpClient::statusListResponse(self::issueToken(expiresAt: null, ttl: null))]),
            $cache,
        );

        // act
        $resolver->fetch(self::LIST_URI);

        // assert
        fact($cache->values)->isEmptyArray();
    }

    public function testRefetchesWhenTheCachedCopyDoesNotVerify(): void
    {
        // arrange: a cache entry signed by someone else
        $http = new FakeHttpClient([self::LIST_URI => FakeHttpClient::statusListResponse(self::issueToken())]);
        $cache = new ArrayCache;
        $cache->set(hash('sha256', 'k2gl_tsl_' . self::LIST_URI), ['compact' => self::tamperedToken(), 'fetchedAt' => self::CLOCK]);
        $resolver = self::resolver($http, $cache);

        // act
        $status = $resolver->check(new StatusReference(self::LIST_URI, 0));

        // assert: the fresh copy was fetched and replaced the bad entry
        fact($status->isInvalid())->true();
        fact($http->requests())->count(1);
        fact(array_values($cache->values)[0]['compact'])->notContainsString('tampered');
    }

    public function testResolvesHistoricalStatus(): void
    {
        // arrange
        $http = new FakeHttpClient([
            self::LIST_URI . '?time=' . (self::CLOCK - 1800) => FakeHttpClient::statusListResponse(self::issueToken()),
        ]);
        $cache = new ArrayCache;

        // act
        $token = self::resolver($http, $cache)->fetch(self::LIST_URI, at: self::CLOCK - 1800);

        // assert: the query carried the timestamp, the cache was bypassed
        fact($token->subject())->is(self::LIST_URI);
        fact((string) $http->requests()[0]->getUri())->endsWith('?time=' . (self::CLOCK - 1800));
        fact($cache->values)->isEmptyArray();
    }

    public function testAppendsTheTimeToAnExistingQuery(): void
    {
        // arrange
        $uri = 'https://example.com/statuslists?id=1';
        $http = new FakeHttpClient([$uri . '&time=' . self::CLOCK => FakeHttpClient::statusListResponse(self::issueToken(uri: $uri))]);

        // act
        $token = self::resolver($http, allowedUris: [$uri])->fetch($uri, at: self::CLOCK);

        // assert
        fact($token->subject())->is($uri);
    }

    public function testRejectsAHistoricalResponseThatWasNotValidAtThatTime(): void
    {
        // arrange: a static host ignores the query and serves a token issued after the requested time
        $requested = self::CLOCK - 7200;
        $http = new FakeHttpClient([self::LIST_URI . '?time=' . $requested => FakeHttpClient::statusListResponse(self::issueToken())]);

        // act + assert
        fact(fn () => self::resolver($http)->fetch(self::LIST_URI, at: $requested))
            ->throws(InvalidStatusListTokenException::class, sprintf('served for time %d was not valid then', $requested));
    }

    public function testRejectsAnUntrustedUriBeforeAnyRequest(): void
    {
        // arrange
        $http = new FakeHttpClient([]);
        $resolver = self::resolver($http);

        // act + assert
        fact(fn () => $resolver->fetch('https://other.example/list'))->throws(StatusListFetchFailed::class, 'is not trusted');
        fact($http->requests())->isEmptyArray();
    }

    public function testRejectsAnUntrustedRedirectBeforeFollowingIt(): void
    {
        // arrange
        $http = new FakeHttpClient([self::LIST_URI => new Response(302, ['Location' => 'https://127.0.0.1/admin'])]);

        // act + assert
        fact(fn () => self::resolver($http)->fetch(self::LIST_URI))->throws(StatusListFetchFailed::class, 'is not trusted');
        fact($http->requests())->count(1);
    }

    #[DataProvider('unsafeUrls')]
    public function testRejectsUnsafeConfiguredUrls(string $uri): void
    {
        // act + assert
        fact(fn () => self::resolver(new FakeHttpClient([]), allowedUris: [$uri]))
            ->throws(InvalidArgumentException::class, 'Invalid trusted HTTPS');
    }

    /** @return array<string, array{string}> */
    public static function unsafeUrls(): array
    {
        return [
            'http' => ['http://example.com/status'],
            'file' => ['file:///etc/passwd'],
            'relative' => ['/status'],
            'credentials' => ['https://user:password@example.com/status'],
            'fragment' => ['https://example.com/status#part'],
        ];
    }

    public function testRejectsOversizedResponse(): void
    {
        // arrange
        $http = new FakeHttpClient([self::LIST_URI => FakeHttpClient::statusListResponse(self::issueToken())]);

        // act + assert
        fact(fn () => self::resolver($http, maxResponseBytes: 10)->fetch(self::LIST_URI))
            ->throws(StatusListFetchFailed::class, 'exceeds the configured size limit');
    }

    public function testRejectsOversizedResponseWithoutKnownLength(): void
    {
        // arrange
        $stream = $this->createStub(StreamInterface::class);
        $stream->method('getSize')->willReturn(null);
        $stream->method('eof')->willReturn(false);
        $stream->method('read')->willReturn('12345678901');
        $http = new FakeHttpClient([self::LIST_URI => new Response(200, ['Content-Type' => StatusListResolver::MEDIA_TYPE], $stream)]);

        // act + assert
        fact(fn () => self::resolver($http, maxResponseBytes: 10)->fetch(self::LIST_URI))
            ->throws(StatusListFetchFailed::class, 'exceeds the configured size limit');
    }

    public function testRefetchesWhenTheCacheReturnsAStaleButCorrectlySignedToken(): void
    {
        // arrange
        $http = new FakeHttpClient([self::LIST_URI => FakeHttpClient::statusListResponse(self::issueToken())]);
        $cache = new ArrayCache;
        $cache->set(hash('sha256', 'k2gl_tsl_' . self::LIST_URI), [
            'compact' => self::issueToken(ttl: 60),
            'fetchedAt' => self::CLOCK - 60,
        ]);

        // act
        self::resolver($http, $cache)->fetch(self::LIST_URI);

        // assert
        fact($http->requests())->count(1);
        fact(array_values($cache->values)[0]['fetchedAt'])->is(self::CLOCK);
    }

    public function testAcceptsAnExpiredNowButValidHistoricalToken(): void
    {
        // arrange
        $at = self::CLOCK - 600;
        $compact = self::issueToken(issuedAt: $at - 60, expiresAt: $at + 60);
        $http = new FakeHttpClient([self::LIST_URI . '?time=' . $at => FakeHttpClient::statusListResponse($compact)]);

        // act + assert
        fact(self::resolver($http)->fetch(self::LIST_URI, at: $at)->toCompact())->is($compact);
    }

    public function testRejectsAHistoricalTokenWithoutExpiry(): void
    {
        // arrange
        $at = self::CLOCK - 600;
        $http = new FakeHttpClient([self::LIST_URI . '?time=' . $at => FakeHttpClient::statusListResponse(self::issueToken(expiresAt: null))]);

        // act + assert
        fact(fn () => self::resolver($http)->fetch(self::LIST_URI, at: $at))
            ->throws(InvalidStatusListTokenException::class, 'was not valid then');
    }

    public function testRejectsDuplicateHistoricalTimeParameter(): void
    {
        // arrange
        $uri = self::LIST_URI . '?%74ime=1';
        $http = new FakeHttpClient([]);

        // act + assert
        fact(fn () => self::resolver($http, allowedUris: [$uri])->fetch($uri, at: self::CLOCK))
            ->throws(StatusListFetchFailed::class, 'already contains a time parameter');
        fact($http->requests())->isEmptyArray();
    }

    /** @param list<string> $allowedUris */
    private static function resolver(
        FakeHttpClient $http,
        ?ArrayCache $cache = null,
        array $allowedUris = [self::LIST_URI],
        int $maxResponseBytes = 32 * 1024 * 1024,
    ): StatusListResolver {
        return new StatusListResolver(
            httpClient: $http,
            requestFactory: new Psr17Factory,
            key: self::localVerifier(),
            verifier: new StatusListTokenVerifier(clock: self::CLOCK),
            cache: $cache,
            allowedUris: $allowedUris,
            maxResponseBytes: $maxResponseBytes,
        );
    }

    /** The local token with its signature replaced, so it no longer verifies. */
    private static function tamperedToken(): string
    {
        [$header, $payload] = explode('.', self::issueToken());

        return $header . '.' . $payload . '.tampered';
    }
}

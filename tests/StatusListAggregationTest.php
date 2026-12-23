<?php

declare(strict_types=1);

namespace K2gl\TokenStatusList\Tests;

use InvalidArgumentException;
use K2gl\TokenStatusList\Exception\StatusListFetchFailed;
use K2gl\TokenStatusList\StatusListPrefetchResult;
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
use Psr\SimpleCache\CacheInterface;

use function K2gl\PHPUnitFluentAssertions\fact;

#[CoversClass(StatusListResolver::class)]
#[CoversClass(StatusListPrefetchResult::class)]
final class StatusListAggregationTest extends TokenStatusListTestCase
{
    private const AGGREGATION_URI = 'https://example.com/statuslists';

    private const SECOND_LIST = 'https://example.com/statuslists/2';

    private const THIRD_LIST = 'https://example.com/statuslists/3';

    public function testFetchesAnAggregationUsingJsonContentNegotiation(): void
    {
        // arrange
        $http = new FakeHttpClient([
            self::AGGREGATION_URI => self::aggregationResponse([self::LIST_URI, self::SECOND_LIST, self::LIST_URI]),
        ]);

        // act
        $uris = self::resolver($http)->fetchAggregation(self::AGGREGATION_URI);

        // assert
        fact($uris)->is([self::LIST_URI, self::SECOND_LIST]);
        fact($http->requests()[0]->getHeaderLine('Accept'))->is('application/json');
    }

    public function testPrefetchesForOfflineChecksAndContinuesAfterIndividualFailures(): void
    {
        // arrange
        $untrusted = 'https://untrusted.example/statuslist';
        $http = new FakeHttpClient([
            self::AGGREGATION_URI => self::aggregationResponse([self::LIST_URI, $untrusted, self::SECOND_LIST, self::THIRD_LIST]),
            self::LIST_URI => FakeHttpClient::statusListResponse(self::issueToken()),
            self::SECOND_LIST => new Response(503),
            self::THIRD_LIST => FakeHttpClient::statusListResponse(self::issueToken(uri: self::THIRD_LIST)),
        ]);
        $cache = new ArrayCache;
        $resolver = self::resolver($http, $cache);

        // act
        $result = $resolver->prefetch(self::AGGREGATION_URI);
        $revoked = $resolver->checkCached(new StatusReference(self::LIST_URI, 0));
        $valid = $resolver->checkCached(new StatusReference(self::THIRD_LIST, 1));

        // assert
        fact($result->cached)->is([self::LIST_URI, self::THIRD_LIST]);
        fact($result->failures[$untrusted])->containsString('is not trusted');
        fact($result->failures[self::SECOND_LIST])->containsString('HTTP 503');
        fact($result->isComplete())->false();
        fact($revoked->isInvalid())->true();
        fact($valid->isValid())->true();

        // assert: neither the untrusted URL nor the offline checks made a request
        fact($http->requests())->count(4);
    }

    public function testReportsACompletePrefetch(): void
    {
        // arrange
        $http = new FakeHttpClient([
            self::AGGREGATION_URI => self::aggregationResponse([self::LIST_URI]),
            self::LIST_URI => FakeHttpClient::statusListResponse(self::issueToken()),
        ]);

        // act
        $result = self::resolver($http, new ArrayCache)->prefetch(self::AGGREGATION_URI);

        // assert
        fact($result->isComplete())->true();
        fact($result->cached)->is([self::LIST_URI]);
        fact($result->failures)->isEmptyArray();
    }

    public function testReportsAListWithoutAFreshnessBoundAsUnavailableOffline(): void
    {
        // arrange
        $http = new FakeHttpClient([
            self::AGGREGATION_URI => self::aggregationResponse([self::LIST_URI]),
            self::LIST_URI => FakeHttpClient::statusListResponse(self::issueToken(expiresAt: null, ttl: null)),
        ]);
        $resolver = self::resolver($http, new ArrayCache);

        // act
        $result = $resolver->prefetch(self::AGGREGATION_URI);

        // assert
        fact($result->cached)->isEmptyArray();
        fact($result->failures[self::LIST_URI])->containsString('No fresh verified cached Status List Token');
        fact(fn () => $resolver->checkCached(new StatusReference(self::LIST_URI, 0)))->throws(StatusListFetchFailed::class);
        fact($http->requests())->count(2);
    }

    public function testOfflineCheckRejectsExpiredCacheEntriesWithoutFetching(): void
    {
        // arrange
        $cache = new ArrayCache;
        $cache->set(hash('sha256', 'k2gl_tsl_' . self::LIST_URI), [
            'compact' => self::issueToken(ttl: 30),
            'fetchedAt' => self::CLOCK - 30,
        ]);
        $http = new FakeHttpClient([]);
        $resolver = self::resolver($http, $cache);

        // act + assert
        fact(fn () => $resolver->checkCached(new StatusReference(self::LIST_URI, 0)))
            ->throws(StatusListFetchFailed::class, 'No fresh verified cached');
        fact($http->requests())->isEmptyArray();
    }

    public function testOfflineCheckRejectsInvalidCachedSignaturesWithoutFetching(): void
    {
        // arrange
        [$header, $payload] = explode('.', self::issueToken());
        $cache = new ArrayCache;
        $cache->set(hash('sha256', 'k2gl_tsl_' . self::LIST_URI), [
            'compact' => $header . '.' . $payload . '.tampered',
            'fetchedAt' => self::CLOCK,
        ]);
        $http = new FakeHttpClient([]);

        // act + assert
        fact(fn () => self::resolver($http, $cache)->checkCached(new StatusReference(self::LIST_URI, 0)))
            ->throws(StatusListFetchFailed::class, 'No fresh verified cached');
        fact($http->requests())->isEmptyArray();
    }

    public function testPrefetchRequiresACacheBeforeFetching(): void
    {
        // arrange
        $http = new FakeHttpClient([]);

        // act + assert
        fact(fn () => self::resolver($http)->prefetch(self::AGGREGATION_URI))
            ->throws(InvalidArgumentException::class, 'requires a PSR-16 cache');
        fact($http->requests())->isEmptyArray();
    }

    public function testReportsARejectedCacheWrite(): void
    {
        // arrange
        $http = new FakeHttpClient([
            self::AGGREGATION_URI => self::aggregationResponse([self::LIST_URI]),
            self::LIST_URI => FakeHttpClient::statusListResponse(self::issueToken()),
        ]);
        $cache = $this->createStub(CacheInterface::class);
        $cache->method('get')->willReturn(null);
        $cache->method('set')->willReturn(false);

        // act
        $result = self::resolver($http, $cache)->prefetch(self::AGGREGATION_URI);

        // assert
        fact($result->isComplete())->false();
        fact($result->cached)->isEmptyArray();
        fact($result->failures[self::LIST_URI])->containsString('No fresh verified cached');
    }

    #[DataProvider('invalidAggregations')]
    public function testRejectsMalformedAggregationDocuments(string $json, string $message): void
    {
        // arrange
        $http = new FakeHttpClient([
            self::AGGREGATION_URI => new Response(200, ['Content-Type' => 'application/json'], $json),
        ]);

        // act + assert
        fact(fn () => self::resolver($http)->fetchAggregation(self::AGGREGATION_URI))
            ->throws(StatusListFetchFailed::class, $message);
    }

    /** @return array<string, array{string, string}> */
    public static function invalidAggregations(): array
    {
        return [
            'invalid JSON' => ['{', 'Invalid Status List Aggregation JSON'],
            'missing array' => ['{}', 'non-empty status_lists array'],
            'null array' => ['{"status_lists":null}', 'non-empty status_lists array'],
            'object' => ['{"status_lists":{"0":"https://example.com/list"}}', 'non-empty status_lists array'],
            'empty' => ['{"status_lists":[]}', 'non-empty status_lists array'],
            'non-string' => ['{"status_lists":[1]}', 'must be a URI'],
            'relative' => ['{"status_lists":["/status"]}', 'must be a URI'],
        ];
    }

    public function testRejectsTooManyListEntriesBeforeFetchingAnyList(): void
    {
        // arrange
        $http = new FakeHttpClient([
            self::AGGREGATION_URI => self::aggregationResponse([self::LIST_URI, self::LIST_URI]),
        ]);

        // act + assert
        fact(fn () => self::resolver($http, new ArrayCache)->prefetch(self::AGGREGATION_URI, maxLists: 1))
            ->throws(StatusListFetchFailed::class, 'list count limit');
        fact($http->requests())->count(1);
    }

    public function testRejectsUntrustedAggregationRedirect(): void
    {
        // arrange
        $http = new FakeHttpClient([
            self::AGGREGATION_URI => new Response(302, ['Location' => 'https://untrusted.example/list']),
        ]);

        // act + assert
        fact(fn () => self::resolver($http)->fetchAggregation(self::AGGREGATION_URI))
            ->throws(StatusListFetchFailed::class, 'is not trusted');
        fact($http->requests())->count(1);
    }

    public function testRejectsUnexpectedAggregationMediaType(): void
    {
        // arrange
        $http = new FakeHttpClient([
            self::AGGREGATION_URI => new Response(200, ['Content-Type' => 'text/plain'], '{}'),
        ]);

        // act + assert
        fact(fn () => self::resolver($http)->fetchAggregation(self::AGGREGATION_URI))
            ->throws(StatusListFetchFailed::class, 'Expected application/json');
    }

    /** @param list<string> $uris */
    private static function aggregationResponse(array $uris): Response
    {
        return new Response(
            status: 200,
            headers: ['Content-Type' => 'application/json; charset=utf-8'],
            body: json_encode(['status_lists' => $uris], JSON_THROW_ON_ERROR),
        );
    }

    private static function resolver(FakeHttpClient $http, ?CacheInterface $cache = null): StatusListResolver
    {
        return new StatusListResolver(
            httpClient: $http,
            requestFactory: new Psr17Factory,
            key: self::localVerifier(),
            allowedUris: [self::AGGREGATION_URI, self::LIST_URI, self::SECOND_LIST, self::THIRD_LIST],
            verifier: new StatusListTokenVerifier(clock: self::CLOCK),
            cache: $cache,
        );
    }
}

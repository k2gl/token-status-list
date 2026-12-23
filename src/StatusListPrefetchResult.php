<?php

declare(strict_types=1);

namespace K2gl\TokenStatusList;

/**
 * The result of prefetching a Status List Aggregation into the local cache.
 * Each failed URI retains its own diagnostic.
 */
final class StatusListPrefetchResult
{
    /**
     * @param list<string> $cached
     * @param array<string, string> $failures
     */
    public function __construct(
        public readonly array $cached,
        public readonly array $failures,
    ) {}

    public function isComplete(): bool
    {
        return $this->failures === [];
    }
}

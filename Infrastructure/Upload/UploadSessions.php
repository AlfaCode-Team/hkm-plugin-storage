<?php

declare(strict_types=1);

namespace Plugins\Storage\Infrastructure\Upload;

use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\CachePort;

/**
 * Resumable-upload session state, kept in the CachePort under a TTL.
 *
 * WHY THE CACHE, AND WHAT IT DOES AND DOES NOT PROTECT
 * ----------------------------------------------------
 * A session is a few hundred bytes of bookkeeping (where the object will live,
 * how much has arrived). Putting it in the cache means an abandoned upload
 * EXPIRES BY ITSELF: nobody has to remember to clean it up, which matters because
 * the party that abandoned it is the one that would have had to.
 *
 * The TTL is SLIDING — save() rewrites the entry, so every accepted chunk
 * pushes expiry out by a full $ttl. An upload that is progressing is never cut
 * off mid-flight; one that goes quiet for $ttl seconds is gone.
 *
 * The cache only forgets the SESSION. The chunk bytes live elsewhere (a part file
 * on disk, a multipart upload in the bucket), and forgetting the session leaves
 * them behind with nothing pointing at them. Releasing those is the adapter's
 * job — see LocalStorageAdapter::purgeAbandoned() and
 * S3StorageAdapter::purgeAbandoned() — and is deliberately NOT derived from the
 * cache, because the cache having lost the entry is exactly the situation that
 * needs cleaning up.
 *
 * Do not point this at a cache that evicts under memory pressure without a TTL
 * floor: an evicted live session is an upload that fails at 99%.
 */
final class UploadSessions
{
    /** What an id must look like. It becomes part of a file name, so it is checked on every entry. */
    public const ID_PATTERN = '/\A[a-f0-9]{32}\z/';

    public function __construct(
        private readonly CachePort $cache,
        private readonly int $ttl,
        private readonly string $namespace = 'storage.upload',
    ) {
        if ($ttl < 1) {
            throw new \InvalidArgumentException('Storage: the upload session TTL must be at least 1 second.');
        }
    }

    public function ttl(): int
    {
        return $this->ttl;
    }

    public static function isValidId(string $id): bool
    {
        return preg_match(self::ID_PATTERN, $id) === 1;
    }

    /**
     * @param array<string, mixed> $state
     * @return string the new session id — 128 random bits
     */
    public function create(array $state): string
    {
        $id = bin2hex(random_bytes(16));
        $this->save($id, $state);

        return $id;
    }

    /**
     * @return array<string, mixed>
     * @throws \RuntimeException when the id is malformed, unknown or has expired
     */
    public function load(string $id): array
    {
        if (!self::isValidId($id)) {
            throw new \RuntimeException('Storage: unknown or expired upload.');
        }

        $state = $this->cache->get($this->key($id));
        if (!\is_array($state)) {
            // One message for "never existed" and "expired": telling a caller
            // which one would confirm whether an id they guessed was ever real.
            throw new \RuntimeException('Storage: unknown or expired upload.');
        }

        return $state;
    }

    /** Write the state and restart the TTL. @param array<string, mixed> $state */
    public function save(string $id, array $state): void
    {
        if (!$this->cache->set($this->key($id), $state, $this->ttl)) {
            throw new \RuntimeException('Storage: the upload session could not be saved to the cache.');
        }
    }

    public function forget(string $id): void
    {
        if (self::isValidId($id)) {
            $this->cache->delete($this->key($id));
        }
    }

    /**
     * Run $work with the session locked, so two requests appending to the same
     * upload (a client retrying while the first attempt is still running) cannot
     * interleave their writes.
     *
     * @template T
     * @param callable(): T $work
     * @return T
     */
    public function exclusive(string $id, callable $work): mixed
    {
        if (!self::isValidId($id)) {
            throw new \RuntimeException('Storage: unknown or expired upload.');
        }

        // The lock's own TTL bounds how long a crashed holder can block the
        // session; block() waits up to ten seconds for a live one.
        return $this->cache->lock($this->key($id) . '.lock', 120)->block(10, $work);
    }

    /**
     * Decide what an incoming chunk means for a session, so every adapter applies
     * the SAME rules (they were the part most likely to drift apart).
     *
     * Returns true when the chunk must be written, false when it is a replay of
     * bytes already received. Throws when it is neither.
     *
     * @param array{received: int, total: ?int} $state
     * @param int $maxBytes 0 = no ceiling
     * @throws \InvalidArgumentException
     */
    public static function admit(array $state, int $offset, int $length, int $maxBytes = 0): bool
    {
        if ($offset < 0) {
            throw new \InvalidArgumentException('Storage: the chunk offset must not be negative.');
        }
        if ($length < 1) {
            throw new \InvalidArgumentException('Storage: an empty chunk cannot be appended.');
        }

        $received = $state['received'];

        // Wholly inside what has arrived: a retry whose response was lost.
        if ($offset + $length <= $received) {
            return false;
        }
        if ($offset > $received) {
            throw new \InvalidArgumentException(sprintf(
                'Storage: the chunk starts at byte %d but only %d have been received; chunks may not leave a gap.',
                $offset,
                $received,
            ));
        }
        if ($offset < $received) {
            throw new \InvalidArgumentException(sprintf(
                'Storage: the chunk starts at byte %d and straddles the %d bytes already received; resend from byte %d.',
                $offset,
                $received,
                $received,
            ));
        }

        $after = $received + $length;
        if ($state['total'] !== null && $after > $state['total']) {
            throw new \InvalidArgumentException(sprintf(
                'Storage: the chunk would make the upload %d bytes, past its declared %d.',
                $after,
                $state['total'],
            ));
        }
        if ($maxBytes > 0 && $after > $maxBytes) {
            throw new \InvalidArgumentException(sprintf(
                'Storage: the chunk would make the upload %d bytes, over the %d-byte limit.',
                $after,
                $maxBytes,
            ));
        }

        return true;
    }

    private function key(string $id): string
    {
        return $this->namespace . '.' . $id;
    }
}

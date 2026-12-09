<?php

declare(strict_types=1);

namespace Tests\Unit\Plugins\Storage;

use AlfacodeTeam\Ground\Fakes\FakeCache;
use AlfacodeTeam\Ground\Fakes\FrozenClock;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\ResumableStorage;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Plugins\Storage\Infrastructure\LocalStorageAdapter;
use Plugins\Storage\Infrastructure\Upload\UploadSessions;

#[CoversClass(LocalStorageAdapter::class)]
#[CoversClass(UploadSessions::class)]
final class LocalResumableTest extends TestCase
{
    private const TTL = 3600;

    private string $root;

    private FakeCache $cache;

    private FrozenClock $clock;

    private LocalStorageAdapter $storage;

    protected function setUp(): void
    {
        $this->root = sys_get_temp_dir() . '/psp-storage-resumable-' . bin2hex(random_bytes(6));
        mkdir($this->root, 0775, true);

        $this->clock   = new FrozenClock();
        $this->cache   = new FakeCache($this->clock);
        $this->storage = $this->build();
    }

    protected function tearDown(): void
    {
        $this->deleteTree($this->root);
    }

    private function build(int $maxPut = 0, bool $withCache = true): LocalStorageAdapter
    {
        return new LocalStorageAdapter(
            root:        $this->root,
            maxPutBytes: $maxPut,
            cache:       $withCache ? $this->cache : null,
            uploadTtl:   self::TTL,
            clock:       $this->clock,
        );
    }

    private function deleteTree(string $dir): void
    {
        if (!is_dir($dir) || is_link($dir)) {
            @unlink($dir);

            return;
        }
        foreach (scandir($dir) ?: [] as $entry) {
            if ($entry !== '.' && $entry !== '..') {
                $this->deleteTree($dir . '/' . $entry);
            }
        }
        @rmdir($dir);
    }

    /**
     * What a callable throws, or null. Assertions are made OUTSIDE the catch:
     * PHPUnit's own failure exception is a RuntimeException, so a `fail()` inside
     * `try { } catch (\RuntimeException)` is swallowed — and when the fail text
     * happens to contain the word being asserted, the test passes anyway. Two
     * tests in this file did exactly that until a revert check showed it.
     */
    private function thrown(callable $work): ?\Throwable
    {
        try {
            $work();
        } catch (\Throwable $e) {
            return $e;
        }

        return null;
    }

    /** @return list<string> */
    private function partFiles(): array
    {
        return glob($this->root . '/.resumable/*.part') ?: [];
    }

    // ── The happy path ───────────────────────────────────────────────────────

    public function test_the_adapter_declares_the_capability(): void
    {
        self::assertInstanceOf(ResumableStorage::class, $this->storage);
    }

    public function test_chunks_assemble_into_the_object_and_only_at_completion(): void
    {
        $id = $this->storage->createUpload('movie.bin', 'videos/2026', 11);

        self::assertSame(5, $this->storage->appendChunk($id, 0, 'hello'));
        self::assertSame(11, $this->storage->appendChunk($id, 5, ' world'));
        self::assertSame(11, $this->storage->uploadedBytes($id));

        self::assertFalse($this->storage->exists('videos/2026/movie.bin'), 'nothing may be visible before completion');

        $key = $this->storage->completeUpload($id);

        self::assertSame('videos/2026/movie.bin', $key);
        self::assertSame('hello world', $this->storage->get($key));
        self::assertSame([], $this->partFiles(), 'the chunk data is released');
        self::assertSame([], $this->cache->keys(), 'the session is released');
    }

    public function test_the_published_file_is_private_by_default_and_public_on_request(): void
    {
        $private = $this->storage->createUpload('a.txt');
        $this->storage->appendChunk($private, 0, 'x');
        $this->storage->completeUpload($private);

        $public = $this->storage->createUpload('b.txt', '', null, 'public');
        $this->storage->appendChunk($public, 0, 'x');
        $this->storage->completeUpload($public);

        self::assertSame(0600, fileperms($this->root . '/a.txt') & 0777);
        self::assertSame(0644, fileperms($this->root . '/b.txt') & 0777);
    }

    public function test_an_upload_with_no_declared_size_completes_whenever_the_caller_says(): void
    {
        $id = $this->storage->createUpload('open.txt');
        $this->storage->appendChunk($id, 0, 'abc');

        self::assertSame('abc', $this->storage->get($this->storage->completeUpload($id)));
    }

    public function test_completing_replaces_an_existing_object_atomically(): void
    {
        $this->storage->store('old', 'doc.txt');

        $id = $this->storage->createUpload('doc.txt');
        $this->storage->appendChunk($id, 0, 'new');
        self::assertSame('old', $this->storage->get('doc.txt'), 'the old object stays served until completion');

        $this->storage->completeUpload($id);
        self::assertSame('new', $this->storage->get('doc.txt'));
    }

    // ── Offsets, retries, gaps ───────────────────────────────────────────────

    public function test_a_retried_chunk_is_acknowledged_without_being_written_twice(): void
    {
        $id = $this->storage->createUpload('r.txt', '', 6);
        $this->storage->appendChunk($id, 0, 'abc');

        self::assertSame(3, $this->storage->appendChunk($id, 0, 'abc'), 'a replay reports the current count');
        self::assertSame(6, $this->storage->appendChunk($id, 3, 'def'));
        self::assertSame('abcdef', $this->storage->get($this->storage->completeUpload($id)));
    }

    public function test_a_gap_is_refused_rather_than_zero_filled(): void
    {
        $id = $this->storage->createUpload('g.txt');
        $this->storage->appendChunk($id, 0, 'abc');

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('gap');
        $this->storage->appendChunk($id, 10, 'zzz');
    }

    public function test_a_chunk_straddling_the_received_boundary_is_refused(): void
    {
        $id = $this->storage->createUpload('s.txt');
        $this->storage->appendChunk($id, 0, 'abcd');

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('straddles');
        $this->storage->appendChunk($id, 2, 'cdef');
    }

    public function test_a_chunk_past_the_declared_size_is_refused(): void
    {
        $id = $this->storage->createUpload('o.txt', '', 4);

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('declared');
        $this->storage->appendChunk($id, 0, 'abcde');
    }

    public function test_an_empty_chunk_is_refused(): void
    {
        $id = $this->storage->createUpload('e.txt');

        $this->expectException(\InvalidArgumentException::class);
        $this->storage->appendChunk($id, 0, '');
    }

    public function test_completing_short_of_the_declared_size_is_refused_and_leaves_the_session_to_finish(): void
    {
        $id = $this->storage->createUpload('short.txt', '', 6);
        $this->storage->appendChunk($id, 0, 'abc');

        try {
            $this->storage->completeUpload($id);
            self::fail('a truncated upload must not be published');
        } catch (\InvalidArgumentException) {
        }

        self::assertFalse($this->storage->exists('short.txt'));
        $this->storage->appendChunk($id, 3, 'def');
        self::assertSame('abcdef', $this->storage->get($this->storage->completeUpload($id)));
    }

    public function test_a_part_file_left_longer_than_the_session_says_is_overwritten_not_appended_to(): void
    {
        // A crash between writing the chunk and saving the session leaves the file
        // ahead of the count. The retry must not produce "abcXXXdef".
        $id = $this->storage->createUpload('crash.txt', '', 6);
        $this->storage->appendChunk($id, 0, 'abc');
        file_put_contents($this->partFiles()[0], 'XXXX', FILE_APPEND);

        $this->storage->appendChunk($id, 3, 'def');

        self::assertSame('abcdef', $this->storage->get($this->storage->completeUpload($id)));
    }

    // ── EXPIRY — an abandoned upload must not leak ───────────────────────────

    public function test_an_abandoned_session_expires(): void
    {
        $id = $this->storage->createUpload('gone.txt', '', 10);
        $this->storage->appendChunk($id, 0, 'abc');

        $this->clock->travelSeconds(self::TTL + 1);

        foreach ([
            fn() => $this->storage->appendChunk($id, 3, 'def'),
            fn() => $this->storage->uploadedBytes($id),
            fn() => $this->storage->completeUpload($id),
        ] as $attempt) {
            try {
                $attempt();
                self::fail('an expired session must not be usable');
            } catch (\RuntimeException $e) {
                self::assertStringContainsString('unknown or expired', $e->getMessage());
            }
        }
        self::assertFalse($this->storage->exists('gone.txt'));
    }

    public function test_an_upload_that_keeps_progressing_is_never_cut_off(): void
    {
        $id = $this->storage->createUpload('slow.txt');

        // Each chunk arrives 40 minutes after the last: 2h of wall time, well past
        // the 1h TTL, but never an hour of silence.
        for ($i = 0; $i < 3; $i++) {
            $this->storage->appendChunk($id, $i, (string) $i);
            $this->clock->travelSeconds(2400);
        }

        self::assertSame('012', $this->storage->get($this->storage->completeUpload($id)));
    }

    public function test_an_expired_sessions_chunk_data_is_deleted_by_the_sweep_and_a_live_one_is_not(): void
    {
        $abandoned = $this->storage->createUpload('dead.bin');
        $this->storage->appendChunk($abandoned, 0, str_repeat('x', 1000));

        $this->clock->travelSeconds(self::TTL + 120);

        $live = $this->storage->createUpload('live.bin');
        $this->storage->appendChunk($live, 0, 'still going');

        self::assertCount(2, $this->partFiles());

        self::assertSame(1, $this->storage->purgeAbandoned(dryRun: true), 'a dry run counts the dead one only');
        self::assertCount(2, $this->partFiles(), 'a dry run deletes nothing');

        self::assertSame(1, $this->storage->purgeAbandoned());
        self::assertCount(1, $this->partFiles(), 'the abandoned upload no longer holds disk');

        $this->storage->appendChunk($live, 11, '!');
        self::assertSame('still going!', $this->storage->get($this->storage->completeUpload($live)));
    }

    public function test_touching_an_expired_upload_also_releases_its_bytes(): void
    {
        $id = $this->storage->createUpload('lapsed.bin');
        $this->storage->appendChunk($id, 0, 'abc');
        $this->clock->travelSeconds(self::TTL + 1);

        try {
            $this->storage->uploadedBytes($id);
        } catch (\RuntimeException) {
        }

        self::assertSame([], $this->partFiles());
    }

    // ── Abort ────────────────────────────────────────────────────────────────

    public function test_abort_discards_the_chunks_and_is_idempotent(): void
    {
        $id = $this->storage->createUpload('x.bin');
        $this->storage->appendChunk($id, 0, 'abc');

        $this->storage->abortUpload($id);
        $this->storage->abortUpload($id);
        $this->storage->abortUpload('not-a-real-id');

        self::assertSame([], $this->partFiles());
        $this->expectException(\RuntimeException::class);
        $this->storage->uploadedBytes($id);
    }

    // ── Safety ───────────────────────────────────────────────────────────────

    public function test_the_resumable_directory_is_reserved_for_every_public_method(): void
    {
        $id = $this->storage->createUpload('v.bin');
        $this->storage->appendChunk($id, 0, 'secret chunk');
        $part = '.resumable/' . basename($this->partFiles()[0]);

        foreach ([
            'get'            => fn() => $this->storage->get($part),
            'exists'         => fn() => $this->storage->exists($part),
            'readStream'     => fn() => $this->storage->readStream($part),
            'delete'         => fn() => $this->storage->delete($part),
            'store into it'  => fn() => $this->storage->store('x', 'y', '.resumable'),
            'upload into it' => fn() => $this->storage->createUpload('y', '.Resumable'),
            'temporaryUrl'   => fn() => $this->storage->temporaryUrl($part),
        ] as $what => $attempt) {
            $e = $this->thrown($attempt);

            self::assertInstanceOf(\RuntimeException::class, $e, "{$what}: the reserved directory must be unreachable by path");
            self::assertStringContainsString('reserved', $e->getMessage(), $what);
        }
    }

    public function test_an_upload_id_is_never_used_as_a_path_unless_it_is_pure_hex(): void
    {
        foreach (['../../etc/passwd', '', 'abc', str_repeat('g', 32), str_repeat('a', 31), str_repeat('a', 33) . '/x'] as $bad) {
            $e = $this->thrown(fn() => $this->storage->appendChunk($bad, 0, 'x'));
            self::assertInstanceOf(\RuntimeException::class, $e, "[{$bad}] must be rejected");
            self::assertNull($this->thrown(fn() => $this->storage->abortUpload($bad)), "aborting [{$bad}] must be a quiet no-op");
        }
    }

    public function test_an_id_that_is_not_hex_is_refused_even_if_the_cache_somehow_holds_it(): void
    {
        // Defence in depth: the id is validated before it becomes a cache key, so
        // a state planted under a crafted key is never read back.
        $this->cache->set('storage.upload.local.evil', ['v' => 1, 'key' => 'x', 'visibility' => 'private', 'total' => null, 'received' => 99], 60);

        $e = $this->thrown(fn() => $this->storage->uploadedBytes('evil'));

        self::assertInstanceOf(\RuntimeException::class, $e);
        self::assertStringContainsString('unknown or expired', $e->getMessage());
    }

    public function test_a_traversal_path_is_refused_when_the_upload_is_created(): void
    {
        $this->expectException(\RuntimeException::class);
        $this->storage->createUpload('x.bin', '../outside');
    }

    public function test_a_symlink_already_in_place_is_caught_when_the_upload_is_created(): void
    {
        $outside = sys_get_temp_dir() . '/psp-storage-outside-' . bin2hex(random_bytes(4));
        mkdir($outside);
        symlink($outside, $this->root . '/target');

        try {
            $e = $this->thrown(fn() => $this->storage->createUpload('f.bin', 'target'));

            self::assertInstanceOf(\RuntimeException::class, $e, 'refused up front, before any chunk is accepted');
            self::assertStringContainsString('escapes', $e->getMessage());
            self::assertSame([], $this->partFiles(), 'and no part file was left behind');
        } finally {
            $this->deleteTree($outside);
        }
    }

    public function test_a_symlink_planted_after_creation_is_caught_at_completion(): void
    {
        $outside = sys_get_temp_dir() . '/psp-storage-outside-' . bin2hex(random_bytes(4));
        mkdir($outside);

        try {
            $id = $this->storage->createUpload('f.bin', 'target');
            $this->storage->appendChunk($id, 0, 'abc');
            symlink($outside, $this->root . '/target');

            $e = $this->thrown(fn() => $this->storage->completeUpload($id));

            self::assertInstanceOf(\RuntimeException::class, $e, 'the final path escapes the root');
            self::assertStringContainsString('escapes', $e->getMessage());
            self::assertFileDoesNotExist($outside . '/f.bin');
        } finally {
            $this->deleteTree($outside);
        }
    }

    public function test_the_declared_size_is_checked_against_the_put_limit_up_front(): void
    {
        $storage = $this->build(maxPut: 10);

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('limit');
        $storage->createUpload('big.bin', '', 11);
    }

    public function test_an_unknown_size_is_still_bounded_by_the_put_limit_as_chunks_arrive(): void
    {
        $storage = $this->build(maxPut: 10);
        $id      = $storage->createUpload('big.bin');
        $storage->appendChunk($id, 0, '123456');

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('limit');
        $storage->appendChunk($id, 6, '78901');
    }

    public function test_without_a_cache_every_method_says_why_it_cannot_work(): void
    {
        $storage = $this->build(withCache: false);

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('CachePort');
        $storage->createUpload('x');
    }

    public function test_session_ids_are_unguessable_and_distinct(): void
    {
        $a = $this->storage->createUpload('a');
        $b = $this->storage->createUpload('b');

        self::assertNotSame($a, $b);
        self::assertMatchesRegularExpression('/\A[a-f0-9]{32}\z/', $a);
    }

    public function test_the_ttl_must_be_positive(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new UploadSessions($this->cache, 0);
    }
}

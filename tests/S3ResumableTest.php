<?php

declare(strict_types=1);

namespace Tests\Unit\Plugins\Storage;

use Aws\Command;
use Aws\CommandInterface;
use Aws\Exception\AwsException;
use Aws\History;
use Aws\MockHandler;
use Aws\Middleware;
use Aws\Result;
use Aws\S3\S3Client;
use AlfacodeTeam\Ground\Fakes\FakeCache;
use AlfacodeTeam\Ground\Fakes\FrozenClock;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\ResumableStorage;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Plugins\Storage\Infrastructure\S3StorageAdapter;

/**
 * The S3 mapping, driven against the AWS SDK's MockHandler.
 *
 * WHAT THIS PROVES, AND WHAT IT CANNOT. It proves this adapter issues the right
 * multipart commands, with the right parameters, in the right order, and reacts
 * correctly to the responses the SDK is told to return. It does NOT prove a real
 * bucket accepts them: the responses here are written from the S3 API reference,
 * not captured from S3. No real S3 (or MinIO) was involved.
 */
#[CoversClass(S3StorageAdapter::class)]
final class S3ResumableTest extends TestCase
{
    private const TTL = 3600;

    private MockHandler $mock;

    private History $history;

    private FakeCache $cache;

    private FrozenClock $clock;

    private S3StorageAdapter $storage;

    protected function setUp(): void
    {
        $this->mock    = new MockHandler();
        $this->history = new History();
        $this->clock   = new FrozenClock();
        $this->cache   = new FakeCache($this->clock);

        $client = new S3Client([
            'version'     => 'latest',
            'region'      => 'us-east-1',
            'credentials' => ['key' => 'AKIATEST', 'secret' => 'shh'],
            'handler'     => $this->mock,
        ]);
        $client->getHandlerList()->appendSign(Middleware::history($this->history));

        // Parts of 4 bytes stand in for S3's 5 MiB so the tests stay small.
        $this->storage = new S3StorageAdapter(
            client:       $client,
            bucket:       'bkt',
            cache:        $this->cache,
            uploadTtl:    self::TTL,
            clock:        $this->clock,
            minPartBytes: 4,
        );
    }

    /** @return list<array{0: string, 1: CommandInterface}> */
    private function calls(): array
    {
        $out = [];
        foreach ($this->history as $entry) {
            $out[] = [$entry['command']->getName(), $entry['command']];
        }

        return $out;
    }

    /** @return list<string> */
    private function names(): array
    {
        return array_map(static fn(array $c): string => $c[0], $this->calls());
    }

    private function queueStart(string $s3Id = 'S3-UPLOAD-1'): void
    {
        $this->mock->append(new Result(['UploadId' => $s3Id]));
    }

    public function test_the_adapter_declares_the_capability(): void
    {
        self::assertInstanceOf(ResumableStorage::class, $this->storage);
    }

    public function test_the_full_flow_maps_onto_multipart_commands(): void
    {
        $this->queueStart();
        $this->mock->append(new Result(['ETag' => '"e1"']));
        $this->mock->append(new Result(['ETag' => '"e2"']));
        $this->mock->append(new Result([
            'Parts' => [
                ['PartNumber' => 2, 'ETag' => '"e2"', 'Size' => 3],
                ['PartNumber' => 1, 'ETag' => '"e1"', 'Size' => 5],
            ],
            'IsTruncated' => false,
        ]));
        $this->mock->append(new Result([]));

        $id = $this->storage->createUpload('movie.mp4', 'videos', 8);
        self::assertSame(5, $this->storage->appendChunk($id, 0, 'hello'));
        self::assertSame(8, $this->storage->appendChunk($id, 5, 'bye'));
        $key = $this->storage->completeUpload($id);

        self::assertSame('videos/movie.mp4', $key);
        self::assertSame(
            ['CreateMultipartUpload', 'UploadPart', 'UploadPart', 'ListParts', 'CompleteMultipartUpload'],
            $this->names(),
        );

        $calls = $this->calls();
        self::assertSame('videos/movie.mp4', $calls[0][1]['Key']);
        self::assertSame('private', $calls[0][1]['ACL']);
        self::assertSame(1, $calls[1][1]['PartNumber']);
        self::assertSame(2, $calls[2][1]['PartNumber']);
        self::assertSame('S3-UPLOAD-1', $calls[1][1]['UploadId']);
        self::assertSame('hello', (string) $calls[1][1]['Body']);

        // Completion names the parts S3 reported, in part order, with S3's ETags.
        self::assertSame(
            [['PartNumber' => 1, 'ETag' => '"e1"'], ['PartNumber' => 2, 'ETag' => '"e2"']],
            $calls[4][1]['MultipartUpload']['Parts'],
        );
        self::assertSame([], $this->cache->keys(), 'the session is released on completion');
    }

    public function test_the_s3_upload_id_is_not_the_id_handed_to_the_client(): void
    {
        $this->queueStart('S3-SECRET-UPLOAD-ID');

        $id = $this->storage->createUpload('a.bin');

        self::assertNotSame('S3-SECRET-UPLOAD-ID', $id);
        self::assertMatchesRegularExpression('/\A[a-f0-9]{32}\z/', $id);
    }

    public function test_a_public_upload_asks_for_a_public_acl(): void
    {
        $this->queueStart();
        $this->storage->createUpload('a.bin', '', null, 'public');

        self::assertSame('public-read', $this->calls()[0][1]['ACL']);
    }

    public function test_a_short_non_final_chunk_is_refused_before_anything_is_sent(): void
    {
        $this->queueStart();
        $id = $this->storage->createUpload('a.bin', '', 10);

        try {
            $this->storage->appendChunk($id, 0, 'ab'); // 2 < the 4-byte minimum, and not the last
            self::fail('S3 would only refuse this at completion, after every byte was sent');
        } catch (\InvalidArgumentException $e) {
            self::assertStringContainsString('at least 4 bytes', $e->getMessage());
        }

        self::assertSame(['CreateMultipartUpload'], $this->names(), 'no UploadPart was issued');
    }

    public function test_a_short_final_chunk_is_allowed(): void
    {
        $this->queueStart();
        $this->mock->append(new Result(['ETag' => '"e1"']));
        $this->mock->append(new Result(['ETag' => '"e2"']));

        $id = $this->storage->createUpload('a.bin', '', 6);
        $this->storage->appendChunk($id, 0, 'abcd');

        self::assertSame(6, $this->storage->appendChunk($id, 4, 'ef'));
    }

    public function test_a_retried_chunk_is_not_sent_to_s3_again(): void
    {
        $this->queueStart();
        $this->mock->append(new Result(['ETag' => '"e1"']));
        $id = $this->storage->createUpload('a.bin');
        $this->storage->appendChunk($id, 0, 'abcd');

        self::assertSame(4, $this->storage->appendChunk($id, 0, 'abcd'));
        self::assertSame(['CreateMultipartUpload', 'UploadPart'], $this->names());
    }

    public function test_a_gap_is_refused(): void
    {
        $this->queueStart();
        $id = $this->storage->createUpload('a.bin');

        $this->expectException(\InvalidArgumentException::class);
        $this->storage->appendChunk($id, 4, 'abcd');
    }

    public function test_the_bucket_losing_the_upload_reads_as_an_expired_one_and_drops_the_session(): void
    {
        $this->queueStart();
        $this->mock->append(new AwsException('gone', new Command('UploadPart'), ['code' => 'NoSuchUpload']));
        $id = $this->storage->createUpload('a.bin');

        try {
            $this->storage->appendChunk($id, 0, 'abcd');
            self::fail('the bucket no longer knows this upload');
        } catch (\RuntimeException $e) {
            self::assertStringContainsString('unknown or expired', $e->getMessage());
        }

        self::assertSame([], $this->cache->keys());
    }

    public function test_completion_refuses_when_the_bucket_disagrees_with_the_session(): void
    {
        $this->queueStart();
        $this->mock->append(new Result(['ETag' => '"e1"']));
        $this->mock->append(new Result(['Parts' => [['PartNumber' => 1, 'ETag' => '"e1"', 'Size' => 3]], 'IsTruncated' => false]));

        $id = $this->storage->createUpload('a.bin');
        $this->storage->appendChunk($id, 0, 'abcd');

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('the session recorded');
        $this->storage->completeUpload($id);
    }

    public function test_completion_short_of_the_declared_size_is_refused_without_calling_s3(): void
    {
        $this->queueStart();
        $this->mock->append(new Result(['ETag' => '"e1"']));
        $id = $this->storage->createUpload('a.bin', '', 8);
        $this->storage->appendChunk($id, 0, 'abcd');

        try {
            $this->storage->completeUpload($id);
            self::fail('a truncated upload must not be completed');
        } catch (\InvalidArgumentException) {
        }

        self::assertSame(['CreateMultipartUpload', 'UploadPart'], $this->names());
    }

    public function test_listing_parts_follows_pagination(): void
    {
        $this->queueStart();
        $this->mock->append(new Result(['ETag' => '"e1"']));
        $this->mock->append(new Result(['ETag' => '"e2"']));
        $this->mock->append(new Result(['Parts' => [['PartNumber' => 1, 'ETag' => '"e1"', 'Size' => 4]], 'IsTruncated' => true, 'NextPartNumberMarker' => 1]));
        $this->mock->append(new Result(['Parts' => [['PartNumber' => 2, 'ETag' => '"e2"', 'Size' => 2]], 'IsTruncated' => false]));
        $this->mock->append(new Result([]));

        $id = $this->storage->createUpload('a.bin');
        $this->storage->appendChunk($id, 0, 'abcd');
        $this->storage->appendChunk($id, 4, 'ef');
        $this->storage->completeUpload($id);

        $calls = $this->calls();
        self::assertSame(['ListParts', 'ListParts', 'CompleteMultipartUpload'], array_slice($this->names(), 3));
        self::assertSame(1, $calls[4][1]['PartNumberMarker']);
        self::assertCount(2, $calls[5][1]['MultipartUpload']['Parts']);
    }

    // ── EXPIRY ───────────────────────────────────────────────────────────────

    public function test_an_abandoned_session_expires_and_s3_is_not_asked_about_it(): void
    {
        $this->queueStart();
        $id = $this->storage->createUpload('a.bin');

        $this->clock->travelSeconds(self::TTL + 1);

        foreach ([
            fn() => $this->storage->appendChunk($id, 0, 'abcd'),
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
        self::assertSame(['CreateMultipartUpload'], $this->names());
    }

    public function test_the_sweep_aborts_only_uploads_older_than_the_ttl(): void
    {
        $now = $this->clock->now();
        $this->mock->append(new Result([
            'Uploads' => [
                ['Key' => 'old/one.bin', 'UploadId' => 'U-OLD', 'Initiated' => $now->modify('-3 hours')],
                ['Key' => 'new/two.bin', 'UploadId' => 'U-NEW', 'Initiated' => $now->modify('-5 minutes')],
            ],
            'IsTruncated' => false,
        ]));
        $this->mock->append(new Result([]));

        self::assertSame(1, $this->storage->purgeAbandoned());

        $calls = $this->calls();
        self::assertSame(['ListMultipartUploads', 'AbortMultipartUpload'], $this->names());
        self::assertSame('U-OLD', $calls[1][1]['UploadId']);
        self::assertSame('old/one.bin', $calls[1][1]['Key']);
    }

    public function test_a_dry_run_sweep_counts_and_aborts_nothing(): void
    {
        $this->mock->append(new Result([
            'Uploads' => [['Key' => 'old.bin', 'UploadId' => 'U-OLD', 'Initiated' => $this->clock->now()->modify('-3 hours')]],
            'IsTruncated' => false,
        ]));

        self::assertSame(1, $this->storage->purgeAbandoned(dryRun: true));
        self::assertSame(['ListMultipartUploads'], $this->names());
    }

    public function test_the_sweep_follows_pagination_and_tolerates_a_concurrent_completion(): void
    {
        $old = $this->clock->now()->modify('-3 hours');
        $this->mock->append(new Result([
            'Uploads' => [['Key' => 'a', 'UploadId' => 'U1', 'Initiated' => $old]],
            'IsTruncated' => true, 'NextKeyMarker' => 'a', 'NextUploadIdMarker' => 'U1',
        ]));
        $this->mock->append(new AwsException('gone', new Command('AbortMultipartUpload'), ['code' => 'NoSuchUpload']));
        $this->mock->append(new Result([
            'Uploads' => [['Key' => 'b', 'UploadId' => 'U2', 'Initiated' => $old]],
            'IsTruncated' => false,
        ]));
        $this->mock->append(new Result([]));

        self::assertSame(1, $this->storage->purgeAbandoned(), 'U1 finished by itself; only U2 was aborted');
        self::assertSame('a', $this->calls()[2][1]['KeyMarker']);
    }

    // ── Abort ────────────────────────────────────────────────────────────────

    public function test_abort_aborts_the_multipart_upload_and_forgets_the_session(): void
    {
        $this->queueStart('S3-X');
        $this->mock->append(new Result([]));
        $id = $this->storage->createUpload('a.bin');

        $this->storage->abortUpload($id);
        $this->storage->abortUpload($id); // second time: nothing left, no error, no call

        $calls = $this->calls();
        self::assertSame(['CreateMultipartUpload', 'AbortMultipartUpload'], $this->names());
        self::assertSame('S3-X', $calls[1][1]['UploadId']);
        self::assertSame([], $this->cache->keys());
    }

    public function test_the_put_limit_bounds_the_declared_size(): void
    {
        $client  = new S3Client(['version' => 'latest', 'region' => 'us-east-1', 'credentials' => ['key' => 'k', 'secret' => 's'], 'handler' => $this->mock]);
        $storage = new S3StorageAdapter($client, 'bkt', maxPutBytes: 10, cache: $this->cache);

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('limit');
        $storage->createUpload('a.bin', '', 11);
    }

    public function test_without_a_cache_it_says_why_it_cannot_work(): void
    {
        $client  = new S3Client(['version' => 'latest', 'region' => 'us-east-1', 'credentials' => ['key' => 'k', 'secret' => 's'], 'handler' => $this->mock]);
        $storage = new S3StorageAdapter($client, 'bkt');

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('CachePort');
        $storage->createUpload('a.bin');
    }
}

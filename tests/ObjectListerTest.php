<?php

declare(strict_types=1);

namespace Tests\Unit\Plugins\Storage;

use Aws\MockHandler;
use Aws\Middleware;
use Aws\History;
use Aws\Result;
use Aws\S3\S3Client;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Plugins\Storage\Infrastructure\Encryption\LocalObjectLister;
use Plugins\Storage\Infrastructure\Encryption\S3ObjectLister;

#[CoversClass(LocalObjectLister::class)]
#[CoversClass(S3ObjectLister::class)]
final class ObjectListerTest extends TestCase
{
    private string $root;

    protected function setUp(): void
    {
        $this->root = sys_get_temp_dir() . '/psp-storage-lister-' . bin2hex(random_bytes(6));
        mkdir($this->root . '/a', 0775, true);
        mkdir($this->root . '/.resumable', 0775, true);
        foreach (['a-b', 'a.b', 'a/b', 'a0', 'z', '.resumable/x.part', '.hidden', 'a/.tmp'] as $f) {
            file_put_contents($this->root . '/' . $f, 'x');
        }
        symlink($this->root . '/z', $this->root . '/link');
    }

    protected function tearDown(): void
    {
        exec('rm -rf ' . escapeshellarg($this->root));
    }

    public function test_keys_come_out_in_byte_order_not_directory_walk_order(): void
    {
        // "a.b" (0x2E) sorts before "a/b" (0x2F), but a directory walk visits the
        // directory "a" first. --after is only a valid resume point if the order is
        // the one S3 would give.
        self::assertSame(
            ['a-b', 'a.b', 'a/b', 'a0', 'z'],
            iterator_to_array((new LocalObjectLister($this->root))->keys(), false),
        );
    }

    public function test_hidden_files_the_chunk_directory_and_links_are_not_objects(): void
    {
        $keys = iterator_to_array((new LocalObjectLister($this->root))->keys(), false);

        foreach (['.hidden', '.resumable/x.part', 'a/.tmp', 'link'] as $not) {
            self::assertNotContains($not, $keys);
        }
    }

    public function test_after_and_prefix(): void
    {
        $lister = new LocalObjectLister($this->root);

        self::assertSame(['a0', 'z'], iterator_to_array($lister->keys('', 'a/b'), false));
        self::assertSame(['a/b'], iterator_to_array($lister->keys('a'), false));
        self::assertSame([], iterator_to_array($lister->keys('nothing-here'), false));
    }

    public function test_a_prefix_cannot_climb_out_of_the_root(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        iterator_to_array((new LocalObjectLister($this->root))->keys('../'));
    }

    public function test_s3_listing_pages_skips_folder_markers_and_resumes_after_a_key(): void
    {
        $mock    = new MockHandler();
        $history = new History();
        $client  = new S3Client(['version' => 'latest', 'region' => 'us-east-1', 'credentials' => ['key' => 'k', 'secret' => 's'], 'handler' => $mock]);
        $client->getHandlerList()->appendSign(Middleware::history($history));

        $mock->append(new Result(['Contents' => [['Key' => 'a'], ['Key' => 'dir/']], 'IsTruncated' => true, 'NextContinuationToken' => 'TOK']));
        $mock->append(new Result(['Contents' => [['Key' => 'b']], 'IsTruncated' => false]));

        $keys = iterator_to_array((new S3ObjectLister($client, 'bkt'))->keys('docs/', 'docs/0'), false);

        self::assertSame(['a', 'b'], $keys);
        $calls = [];
        foreach ($history as $e) {
            $calls[] = $e['command'];
        }
        self::assertSame('docs/', $calls[0]['Prefix']);
        self::assertSame('docs/0', $calls[0]['StartAfter'], 'the resume point goes on the first request');
        self::assertSame('TOK', $calls[1]['ContinuationToken']);
        self::assertArrayNotHasKey('StartAfter', $calls[1]->toArray(), 'afterwards the token carries the position');
    }
}

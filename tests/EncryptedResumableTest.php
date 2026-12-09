<?php

declare(strict_types=1);

namespace Tests\Unit\Plugins\Storage;

use AlfacodeTeam\Ground\Fakes\FakeCache;
use AlfacodeTeam\Ground\Fakes\FrozenClock;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\ResumableStorage;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Plugins\Storage\Infrastructure\Encryption\EncryptingResumableStorage;
use Plugins\Storage\Infrastructure\Encryption\EnvelopeException;
use Plugins\Storage\Infrastructure\LocalStorageAdapter;
use Tests\Unit\Plugins\Storage\Support\KeyedEncrypter;

#[CoversClass(EncryptingResumableStorage::class)]
final class EncryptedResumableTest extends TestCase
{
    private const TTL = 3600;

    private string $root;

    private FrozenClock $clock;

    private FakeCache $cache;

    private LocalStorageAdapter $local;

    private EncryptingResumableStorage $storage;

    protected function setUp(): void
    {
        $this->root = sys_get_temp_dir() . '/psp-storage-encres-' . bin2hex(random_bytes(6));
        mkdir($this->root, 0775, true);

        $this->clock = new FrozenClock();
        $this->cache = new FakeCache($this->clock);
        $this->local = new LocalStorageAdapter($this->root, cache: $this->cache, uploadTtl: self::TTL, clock: $this->clock);
        $this->storage = new EncryptingResumableStorage(
            $this->local,
            new KeyedEncrypter([KeyedEncrypter::key('k1')]),
            '1',
            $this->cache,
            self::TTL,
        );
    }

    protected function tearDown(): void
    {
        $this->deleteTree($this->root);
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

    public function test_chunks_become_one_encrypted_object_that_reads_back(): void
    {
        $id = $this->storage->createUpload('scan.pdf', 'docs', 11);
        self::assertSame(5, $this->storage->appendChunk($id, 0, 'hello'));
        self::assertSame(11, $this->storage->appendChunk($id, 5, ' world'));

        self::assertFalse($this->storage->exists('docs/scan.pdf'), 'invisible until completion');

        $key = $this->storage->completeUpload($id);

        self::assertSame('docs/scan.pdf', $key);
        self::assertSame('hello world', $this->storage->get($key));
        self::assertStringNotContainsString('hello', (string) file_get_contents($this->root . '/docs/scan.pdf'));
    }

    public function test_no_plaintext_is_ever_staged_on_disk_while_the_upload_is_open(): void
    {
        $id = $this->storage->createUpload('secret.txt');
        $this->storage->appendChunk($id, 0, 'TOP-SECRET-PLAINTEXT');

        $parts = glob($this->root . '/.resumable/*.part') ?: [];
        self::assertCount(1, $parts);
        self::assertStringNotContainsString('TOP-SECRET-PLAINTEXT', (string) file_get_contents($parts[0]));
    }

    public function test_an_upload_with_no_chunks_completes_to_an_empty_readable_object(): void
    {
        $id  = $this->storage->createUpload('empty.txt');
        $key = $this->storage->completeUpload($id);

        self::assertSame('', $this->storage->get($key));
    }

    public function test_completion_writes_the_terminator_so_a_cut_object_is_detectable(): void
    {
        $id = $this->storage->createUpload('t.txt');
        $this->storage->appendChunk($id, 0, 'abc');
        $this->storage->completeUpload($id);

        // Drop the final (empty) frame as an attacker with bucket access could.
        $raw   = (string) file_get_contents($this->root . '/t.txt');
        $h     = fopen('php://memory', 'w+b');
        fwrite($h, $raw);
        rewind($h);
        \Plugins\Storage\Infrastructure\Encryption\Envelope::readHeader($h);
        $headerLen = ftell($h);
        $first     = unpack('N', (string) fread($h, 4))[1];
        fclose($h);
        file_put_contents($this->root . '/t.txt', substr($raw, 0, $headerLen + 4 + $first));

        $this->expectException(EnvelopeException::class);
        $this->storage->get('t.txt');
    }

    public function test_a_retry_and_a_short_total_behave_as_on_the_plain_adapter(): void
    {
        $id = $this->storage->createUpload('r.txt', '', 6);
        $this->storage->appendChunk($id, 0, 'abc');
        self::assertSame(3, $this->storage->appendChunk($id, 0, 'abc'), 'a retry is acknowledged, not re-encrypted into a second frame');

        try {
            $this->storage->completeUpload($id);
            self::fail('short of the declared size');
        } catch (\InvalidArgumentException) {
        }

        $this->storage->appendChunk($id, 3, 'def');
        self::assertSame('abcdef', $this->storage->get($this->storage->completeUpload($id)));
    }

    public function test_a_gap_is_refused(): void
    {
        $id = $this->storage->createUpload('g.txt');

        $this->expectException(\InvalidArgumentException::class);
        $this->storage->appendChunk($id, 5, 'x');
    }

    public function test_the_put_limit_applies_to_plaintext(): void
    {
        $storage = new EncryptingResumableStorage($this->local, new KeyedEncrypter([KeyedEncrypter::key('k1')]), '1', $this->cache, self::TTL, maxPutBytes: 10);

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('limit');
        $storage->createUpload('big', '', 11);
    }

    public function test_an_abandoned_encrypted_upload_expires_and_its_chunks_are_swept(): void
    {
        $id = $this->storage->createUpload('dead.bin');
        $this->storage->appendChunk($id, 0, str_repeat('x', 500));
        $this->clock->travelSeconds(self::TTL + 120);

        try {
            $this->storage->appendChunk($id, 500, 'y');
            self::fail('expired');
        } catch (\RuntimeException $e) {
            self::assertStringContainsString('unknown or expired', $e->getMessage());
        }

        // The decorator's session is gone; the inner part file is released by the
        // inner adapter's sweep.
        self::assertSame(1, $this->local->purgeAbandoned());
        self::assertSame([], glob($this->root . '/.resumable/*.part') ?: []);
    }

    public function test_abort_releases_the_inner_upload(): void
    {
        $id = $this->storage->createUpload('a.bin');
        $this->storage->appendChunk($id, 0, 'abc');
        $this->storage->abortUpload($id);
        $this->storage->abortUpload($id);

        self::assertSame([], glob($this->root . '/.resumable/*.part') ?: []);
        $this->expectException(\RuntimeException::class);
        $this->storage->uploadedBytes($id);
    }

    public function test_it_declares_the_capability(): void
    {
        self::assertInstanceOf(ResumableStorage::class, $this->storage);
    }
}

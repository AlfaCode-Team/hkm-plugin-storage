<?php

declare(strict_types=1);

namespace Tests\Unit\Plugins\Storage;

use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\EncryptionPort;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\RangeReadableStorage;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\ResumableStorage;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Plugins\Storage\Infrastructure\Encryption\DecryptingStream;
use Plugins\Storage\Infrastructure\Encryption\EncryptingStorage;
use Plugins\Storage\Infrastructure\Encryption\Envelope;
use Plugins\Storage\Infrastructure\Encryption\EnvelopeException;
use Plugins\Storage\Infrastructure\Encryption\FrameReader;
use Plugins\Storage\Infrastructure\Encryption\ObjectState;
use Plugins\Storage\Infrastructure\Encryption\RewriteOutcome;
use Plugins\Storage\Infrastructure\LocalStorageAdapter;
use Tests\Unit\Plugins\Storage\Support\KeyedEncrypter;
use Tests\Unit\Plugins\Storage\Support\SpyStorage;

#[CoversClass(EncryptingStorage::class)]
#[CoversClass(Envelope::class)]
#[CoversClass(FrameReader::class)]
#[CoversClass(DecryptingStream::class)]
final class EncryptingStorageTest extends TestCase
{
    private string $root;

    private LocalStorageAdapter $local;

    protected function setUp(): void
    {
        $this->root  = sys_get_temp_dir() . '/psp-storage-enc-' . bin2hex(random_bytes(6));
        $this->local = new LocalStorageAdapter($this->root);
        mkdir($this->root, 0775, true);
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

    private function storage(string $version = '1', array $keys = ['k1'], bool $plaintext = false, int $maxPut = 0, int $maxGet = 16777216): EncryptingStorage
    {
        return new EncryptingStorage(
            $this->local,
            new KeyedEncrypter(array_map([KeyedEncrypter::class, 'key'], $keys)),
            $version,
            $maxGet,
            $maxPut,
            $plaintext,
        );
    }

    private function raw(string $key): string
    {
        return (string) file_get_contents($this->root . '/' . $key);
    }

    private function putRaw(string $key, string $bytes): void
    {
        file_put_contents($this->root . '/' . $key, $bytes);
    }

    // ── Round trips ──────────────────────────────────────────────────────────

    public function test_a_stored_object_reads_back_and_is_not_plaintext_on_disk(): void
    {
        $s = $this->storage();
        $s->store('the launch codes are 0000', 'plan.txt', 'docs');

        self::assertSame('the launch codes are 0000', $s->get('docs/plan.txt'));
        self::assertStringStartsWith(Envelope::MAGIC, $this->raw('docs/plan.txt'));
        self::assertStringNotContainsString('launch codes', $this->raw('docs/plan.txt'));
    }

    /** @return iterable<string, array{0: int}> */
    public static function sizes(): iterable
    {
        yield 'empty'                    => [0];
        yield 'one byte'                 => [1];
        yield 'just under a frame'       => [Envelope::FRAME_BYTES - 1];
        yield 'exactly one frame'        => [Envelope::FRAME_BYTES];
        yield 'one frame and a byte'     => [Envelope::FRAME_BYTES + 1];
        yield 'exactly three frames'     => [3 * Envelope::FRAME_BYTES];
    }

    #[\PHPUnit\Framework\Attributes\DataProvider('sizes')]
    public function test_every_frame_boundary_round_trips_through_store_and_storeStream(int $size): void
    {
        $plain = $size === 0 ? '' : random_bytes($size);
        $s     = $this->storage(maxGet: 8 * Envelope::FRAME_BYTES);

        $s->store($plain, 'a.bin');
        $viaStore = $s->get('a.bin');

        $h = fopen('php://memory', 'w+b');
        fwrite($h, $plain);
        rewind($h);
        $s->storeStream($h, 'b.bin');
        fclose($h);

        self::assertTrue($plain === $viaStore, 'store() then get()');
        self::assertTrue($plain === $s->get('b.bin'), 'storeStream() then get()');

        $stream = $s->readStream('b.bin');
        $read   = stream_get_contents($stream);
        fclose($stream);
        self::assertTrue($plain === $read, 'readStream()');
    }

    public function test_a_stream_can_be_read_in_small_pieces(): void
    {
        $s = $this->storage();
        $s->store(str_repeat('0123456789', 1000), 'p.txt');

        $stream = $s->readStream('p.txt');
        $out    = '';
        while (!feof($stream)) {
            $out .= fread($stream, 7);
        }
        fclose($stream);

        self::assertSame(10000, strlen($out));
        self::assertSame(str_repeat('0123456789', 1000), $out);
    }

    public function test_visibility_is_ignored_and_the_object_is_private(): void
    {
        $this->storage()->store('x', 'pub.txt', '', 'public');

        self::assertSame(0600, fileperms($this->root . '/pub.txt') & 0777);
    }

    public function test_direct_urls_are_refused_because_they_would_serve_ciphertext(): void
    {
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('ciphertext');
        $this->storage()->temporaryUrl('a.txt');
    }

    public function test_range_reads_are_not_claimed(): void
    {
        self::assertNotInstanceOf(RangeReadableStorage::class, $this->storage());
        self::assertNotInstanceOf(ResumableStorage::class, $this->storage(), 'a plain decorator does not claim resumability');
    }

    public function test_the_put_limit_applies_to_plaintext_not_ciphertext(): void
    {
        $s = $this->storage(maxPut: 1000);
        $s->store(str_repeat('a', 1000), 'ok.txt'); // ciphertext is ~1.8x this

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('limit');
        $s->store(str_repeat('a', 1001), 'big.txt');
    }

    public function test_the_stream_put_limit_rejects_rather_than_truncates(): void
    {
        $s = $this->storage(maxPut: 100);
        $h = fopen('php://memory', 'w+b');
        fwrite($h, str_repeat('a', 101));
        rewind($h);

        $e = null;
        try {
            $s->storeStream($h, 'big.txt');
        } catch (\RuntimeException $caught) {
            $e = $caught;
        }

        self::assertNotNull($e, 'an over-limit stream must be rejected, not truncated');
        self::assertStringContainsString('storeStream() limit', $e->getMessage());
        self::assertFileDoesNotExist($this->root . '/big.txt');
    }

    public function test_get_is_bounded_and_says_to_stream(): void
    {
        $s = $this->storage(maxGet: 10);
        $s->store(str_repeat('a', 11), 'big.txt');

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('readStream');
        $s->get('big.txt');
    }

    // ── Tampering — the property authenticated framing exists for ────────────

    /** Split an object's raw bytes into [header, frames[]]. @return array{0: string, 1: list<string>} */
    private function frames(string $key): array
    {
        $h      = fopen($this->root . '/' . $key, 'rb');
        $header = Envelope::readHeader($h);
        $frames = [];
        while (($p = fread($h, 4)) !== '' && $p !== false) {
            $len      = unpack('N', $p)[1];
            $frames[] = $p . fread($h, $len);
        }
        fclose($h);

        return [$header->raw, $frames];
    }

    private function multiFrame(string $key = 'm.bin'): string
    {
        $plain = random_bytes(Envelope::FRAME_BYTES * 2 + 10); // 3 frames
        $this->storage(maxGet: 4 * Envelope::FRAME_BYTES)->store($plain, $key);

        return $plain;
    }

    /**
     * The object must be refused through BOTH read paths, for THIS reason.
     *
     * The reason is asserted because several guards overlap: a frame cut short
     * would also fail to decrypt, and an empty length prefix would also read as an
     * invalid length. A test that only checks "some EnvelopeException" stays green
     * when the guard it was written for is deleted — which a revert check showed.
     */
    private function assertRefused(string $key, string $why, string $because): void
    {
        $s = $this->storage(maxGet: 4 * Envelope::FRAME_BYTES);

        $e = null;
        try {
            $s->get($key);
        } catch (EnvelopeException $caught) {
            $e = $caught;
        }
        self::assertNotNull($e, "{$why}: get() served a damaged object");
        self::assertStringContainsString($because, $e->getMessage(), "{$why}: get()");

        // And through the stream API — fread() must THROW, never look like EOF.
        $stream = $s->readStream($key);
        $e      = null;
        try {
            while (!feof($stream)) {
                $chunk = fread($stream, 65536);
                self::assertNotFalse($chunk);
            }
        } catch (EnvelopeException $caught) {
            $e = $caught;
        } finally {
            fclose($stream);
        }
        self::assertNotNull($e, "{$why}: the stream ended quietly");
        self::assertStringContainsString($because, $e->getMessage(), "{$why}: stream");
    }

    public function test_a_flipped_ciphertext_byte_is_refused(): void
    {
        $this->multiFrame();
        $bytes = $this->raw('m.bin');
        $bytes[strlen($bytes) - 100] = $bytes[strlen($bytes) - 100] ^ "\x01";
        $this->putRaw('m.bin', $bytes);

        $this->assertRefused('m.bin', 'bit flip', 'could not be decrypted');
    }

    public function test_a_truncated_object_is_refused_not_served_shorter(): void
    {
        $this->multiFrame();
        [$header, $frames] = $this->frames('m.bin');
        $this->putRaw('m.bin', $header . $frames[0] . $frames[1]); // final frame dropped

        $this->assertRefused('m.bin', 'dropped final frame', 'before its final frame');
    }

    public function test_an_object_cut_mid_frame_is_refused(): void
    {
        $this->multiFrame();
        $this->putRaw('m.bin', substr($this->raw('m.bin'), 0, -50));

        $this->assertRefused('m.bin', 'cut inside a frame', 'ends inside a frame');
    }

    public function test_reordered_frames_are_refused(): void
    {
        $this->multiFrame();
        [$header, $frames] = $this->frames('m.bin');
        $this->putRaw('m.bin', $header . $frames[1] . $frames[0] . $frames[2]);

        $this->assertRefused('m.bin', 'swapped frames', 'out of order');
    }

    public function test_a_duplicated_frame_is_refused(): void
    {
        $this->multiFrame();
        [$header, $frames] = $this->frames('m.bin');
        $this->putRaw('m.bin', $header . $frames[0] . $frames[0] . $frames[1] . $frames[2]);

        $this->assertRefused('m.bin', 'duplicated frame', 'out of order');
    }

    public function test_data_appended_after_the_final_frame_is_refused(): void
    {
        $this->multiFrame();
        $this->putRaw('m.bin', $this->raw('m.bin') . 'trailing');

        $this->assertRefused('m.bin', 'trailing bytes', 'after its final frame');
    }

    public function test_frames_spliced_from_another_object_are_refused(): void
    {
        $this->multiFrame('one.bin');
        $this->multiFrame('two.bin');
        [$headerOne, $framesOne] = $this->frames('one.bin');
        [, $framesTwo]           = $this->frames('two.bin');
        $this->putRaw('one.bin', $headerOne . $framesOne[0] . $framesTwo[1] . $framesOne[2]);

        $this->assertRefused('one.bin', 'foreign frame', 'does not belong');
    }

    public function test_an_edited_key_version_label_is_refused(): void
    {
        $this->storage('1')->store('hello', 'v.txt');
        $bytes = $this->raw('v.txt');
        // Header: 7 magic + 16 nonce + 1 length, then the label "1".
        $bytes[24] = '2';
        $this->putRaw('v.txt', $bytes);

        $this->assertRefused('v.txt', 'relabelled header', 'does not belong');
    }

    public function test_a_hostile_frame_length_cannot_make_the_reader_allocate(): void
    {
        $this->storage()->store('hello', 'h.txt');
        $header = $this->frames('h.txt')[0];
        $this->putRaw('h.txt', $header . pack('N', 0xFFFFFFF0) . 'x');

        $this->assertRefused('h.txt', 'huge length', 'invalid frame length');
    }

    public function test_a_truncated_header_is_refused_not_read_as_plaintext(): void
    {
        $this->putRaw('t.txt', Envelope::MAGIC . 'short');

        $s = $this->storage(plaintext: true); // even where plaintext is allowed
        $this->expectException(EnvelopeException::class);
        $this->expectExceptionMessage('truncated header');
        $s->get('t.txt');
    }

    public function test_the_wrong_key_is_refused_without_naming_anything_secret(): void
    {
        $this->storage('1', ['k1'])->store('hello', 'k.txt');

        try {
            $this->storage('1', ['other-key'])->get('k.txt');
            self::fail('wrong key');
        } catch (EnvelopeException $e) {
            self::assertStringNotContainsString(bin2hex(KeyedEncrypter::key('k1')), $e->getMessage());
            self::assertStringNotContainsString('hello', $e->getMessage());
            self::assertStringNotContainsString('cannot decrypt', $e->getMessage(), "the port's own text must not leak through");
        }
    }

    // ── Legacy plaintext ─────────────────────────────────────────────────────

    public function test_a_plaintext_object_is_refused_by_default(): void
    {
        $this->putRaw('legacy.txt', 'written before encryption');

        $this->expectException(EnvelopeException::class);
        $this->expectExceptionMessage('not encrypted');
        $this->storage()->get('legacy.txt');
    }

    public function test_a_plaintext_object_is_served_only_when_explicitly_allowed(): void
    {
        $this->putRaw('legacy.txt', 'written before encryption');

        self::assertSame('written before encryption', $this->storage(plaintext: true)->get('legacy.txt'));
    }

    // ── KEY ROTATION — the gate ──────────────────────────────────────────────

    public function test_an_object_encrypted_under_a_rotated_away_key_version_is_still_readable(): void
    {
        // Written under key K1, labelled "1".
        $this->storage('1', ['k1'])->store('written before the rotation', 'old.txt');

        // Rotated: K2 is current, K1 is kept as the previous key, label is "2".
        $rotated = $this->storage('2', ['k2', 'k1']);

        self::assertSame('written before the rotation', $rotated->get('old.txt'));
        self::assertSame(ObjectState::Stale, $rotated->inspect('old.txt'));

        // New writes use the new label, and read back too.
        $rotated->store('written after', 'new.txt');
        self::assertSame(ObjectState::Current, $rotated->inspect('new.txt'));
        self::assertSame('written after', $rotated->get('new.txt'));
    }

    public function test_a_dry_run_rewrites_nothing(): void
    {
        $this->storage('1', ['k1'])->store('payload', 'old.txt');
        $before = $this->raw('old.txt');

        $spy      = new SpyStorage($this->local);
        $rotated  = new EncryptingStorage($spy, new KeyedEncrypter([KeyedEncrypter::key('k2'), KeyedEncrypter::key('k1')]), '2');

        // --verify: the whole decrypt + re-encrypt + compare runs...
        self::assertSame(RewriteOutcome::Verified, $rotated->rewrite('old.txt', commit: false));

        // ...and not one byte reached the store.
        self::assertSame(0, $spy->writes);
        self::assertTrue($before === $this->raw('old.txt'), 'the object is byte-identical');
        self::assertSame(ObjectState::Stale, $rotated->inspect('old.txt'));
    }

    public function test_committing_rewrites_under_the_new_version_and_the_old_key_can_then_be_retired(): void
    {
        $this->storage('1', ['k1'])->store('payload', 'doc.txt', 'a/b');

        $rotated = $this->storage('2', ['k2', 'k1']);
        self::assertSame(RewriteOutcome::Rewritten, $rotated->rewrite('a/b/doc.txt', commit: true));
        self::assertSame(ObjectState::Current, $rotated->inspect('a/b/doc.txt'));

        // K1 is now retired: only K2 is configured. The rewritten object still reads...
        $retired = $this->storage('2', ['k2']);
        self::assertSame('payload', $retired->get('a/b/doc.txt'));
    }

    public function test_without_rekeying_retiring_the_old_key_loses_the_object_which_is_why_the_gate_exists(): void
    {
        $this->storage('1', ['k1'])->store('payload', 'doc.txt');

        $this->expectException(EnvelopeException::class);
        $this->storage('2', ['k2'])->get('doc.txt'); // K1 dropped before rekey
    }

    public function test_an_object_that_will_not_decrypt_is_left_untouched_rather_than_reencrypted_from_garbage(): void
    {
        $this->storage('1', ['k1'])->store('payload', 'doc.txt');
        $before = $this->raw('doc.txt');

        $spy     = new SpyStorage($this->local);
        $noOldKey = new EncryptingStorage($spy, new KeyedEncrypter([KeyedEncrypter::key('k2')]), '2');

        try {
            $noOldKey->rewrite('doc.txt', commit: true);
            self::fail('the old key is gone');
        } catch (EnvelopeException) {
        }

        self::assertSame(0, $spy->writes);
        self::assertTrue($before === $this->raw('doc.txt'));
    }

    public function test_an_object_rewritten_by_someone_else_mid_rekey_is_not_clobbered(): void
    {
        $this->storage('1', ['k1'])->store('original', 'doc.txt');

        $spy     = new SpyStorage($this->local);
        $rotated = new EncryptingStorage($spy, new KeyedEncrypter([KeyedEncrypter::key('k2'), KeyedEncrypter::key('k1')]), '2');

        // Read #1 is the source, #2 is the pre-write check. A client rewrites the
        // object between them.
        $spy->beforeRead[2] = fn() => $this->storage('2', ['k2', 'k1'])->store('written by a user meanwhile', 'doc.txt');

        self::assertSame(RewriteOutcome::Changed, $rotated->rewrite('doc.txt', commit: true));
        self::assertSame('written by a user meanwhile', $rotated->get('doc.txt'));
    }

    public function test_rewriting_a_legacy_plaintext_object_encrypts_it(): void
    {
        $this->putRaw('legacy.txt', 'plain');
        $s = $this->storage('1');

        self::assertSame(ObjectState::Plaintext, $s->inspect('legacy.txt'));
        self::assertSame(RewriteOutcome::Rewritten, $s->rewrite('legacy.txt', commit: true));
        self::assertSame(ObjectState::Current, $s->inspect('legacy.txt'));
        self::assertSame('plain', $s->get('legacy.txt'));
        self::assertStringNotContainsString('plain', $this->raw('legacy.txt'));
    }

    public function test_rewriting_keeps_a_multi_frame_object_intact(): void
    {
        $plain = $this->multiFrame('big.bin');

        $rotated = new EncryptingStorage($this->local, new KeyedEncrypter([KeyedEncrypter::key('k2'), KeyedEncrypter::key('k1')]), '2', 4 * Envelope::FRAME_BYTES);
        $rotated->rewrite('big.bin', commit: true);

        self::assertTrue($plain === $rotated->get('big.bin'));
    }

    public function test_the_key_version_label_is_validated(): void
    {
        foreach (['', 'has space', str_repeat('a', 33), "new\nline", 'ü'] as $bad) {
            try {
                $this->storage($bad);
                self::fail("[{$bad}] must be refused");
            } catch (\InvalidArgumentException) {
            }
        }
        self::assertSame('2026-10.a_b', $this->storage('2026-10.a_b')->keyVersion());
    }

    public function test_a_header_claiming_an_unusable_label_is_refused(): void
    {
        foreach ([chr(40) . str_repeat('a', 40), chr(3) . "a b", chr(0)] as $i => $bad) {
            $this->putRaw("bad{$i}.txt", Envelope::MAGIC . str_repeat('n', 16) . $bad);

            $e = null;
            try {
                $this->storage(plaintext: true)->get("bad{$i}.txt");
            } catch (EnvelopeException $caught) {
                $e = $caught;
            }
            self::assertNotNull($e, "label case {$i}");
            self::assertStringContainsString('invalid header', $e->getMessage());
        }
    }

    public function test_visibility_is_ignored_for_streams_too(): void
    {
        $h = fopen('php://memory', 'w+b');
        fwrite($h, 'x');
        rewind($h);
        $this->storage()->storeStream($h, 'pub-stream.txt', '', 'public');

        self::assertSame(0600, fileperms($this->root . '/pub-stream.txt') & 0777);
    }

    public function test_a_copy_that_does_not_decrypt_to_the_original_is_never_written(): void
    {
        // An encrypter that, once switched on, silently alters the data it
        // protects — the frame still authenticates and decrypts, to the WRONG
        // bytes. Only comparing the copy with the original catches it.
        $this->storage('1', ['k1'])->store('payload', 'doc.txt');
        $before = $this->raw('doc.txt');

        $inner = new KeyedEncrypter([KeyedEncrypter::key('k2'), KeyedEncrypter::key('k1')]);
        $port  = new class ($inner) implements EncryptionPort {
            public bool $corrupt = false;

            public function __construct(private readonly KeyedEncrypter $inner) {}

            public function encrypt(mixed $value, bool $serialize = true): string { return $this->inner->encrypt($value, $serialize); }
            public function decrypt(string $payload, bool $unserialize = true): mixed { return $this->inner->decrypt($payload, $unserialize); }
            public function decryptString(string $payload): string { return $this->inner->decryptString($payload); }

            public function encryptString(string $value): string
            {
                return $this->inner->encryptString($this->corrupt ? substr($value, 0, -1) . '!' : $value);
            }
        };

        $spy = new SpyStorage($this->local);
        $s   = new EncryptingStorage($spy, $port, '2');
        $port->corrupt = true;

        $e = null;
        try {
            $s->rewrite('doc.txt', commit: true);
        } catch (EnvelopeException $caught) {
            $e = $caught;
        }

        self::assertNotNull($e, 'a copy that differs from the original must be refused');
        self::assertStringContainsString('did not match the original', $e->getMessage());
        self::assertSame(0, $spy->writes);
        self::assertTrue($before === $this->raw('doc.txt'));
    }

    // ── Against the real Crypto plugin's encrypter, when it is on this machine ─

    public function test_rotation_against_the_real_aes_encrypter(): void
    {
        $file = dirname(__DIR__, 2) . '/hkm-plugin-crypto/Infrastructure/AesEncrypter.php';
        if (!is_file($file)) {
            self::markTestSkipped('hkm-plugin-crypto is not checked out beside this plugin.');
        }
        require_once $file;

        $port = \Plugins\Crypto\Infrastructure\AesEncrypter::class;
        $k1   = base64_encode(random_bytes(32));
        $k2   = base64_encode(random_bytes(32));

        /** @var EncryptionPort $before */
        $before = new $port([$k1]);
        /** @var EncryptionPort $after */
        $after = new $port([$k2, $k1]);
        /** @var EncryptionPort $retired */
        $retired = new $port([$k2]);

        (new EncryptingStorage($this->local, $before, '1'))->store('real cipher', 'r.txt');

        $rotated = new EncryptingStorage($this->local, $after, '2');
        self::assertSame('real cipher', $rotated->get('r.txt'), 'APP_KEY_PREVIOUS keeps the old object readable');
        $rotated->rewrite('r.txt', commit: true);

        self::assertSame('real cipher', (new EncryptingStorage($this->local, $retired, '2'))->get('r.txt'));
    }

    // ── The stream wrapper itself ────────────────────────────────────────────

    public function test_the_decrypting_stream_cannot_be_opened_from_a_url(): void
    {
        DecryptingStream::register();

        self::assertFalse(@fopen(DecryptingStream::SCHEME . '://anything', 'rb'), 'no reader in the context, no stream');
    }
}

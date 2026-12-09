<?php

declare(strict_types=1);

namespace Tests\Unit\Plugins\Storage;

use AlfacodeTeam\Ground\BootedGround;
use AlfacodeTeam\Ground\Fakes\FakeCache;
use AlfacodeTeam\Ground\Fakes\FrozenClock;
use AlfacodeTeam\Ground\PluginGround;
use AlfacodeTeam\Ground\PluginGroundTestCase;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\CachePort;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\ClockPort;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\EncryptionPort;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\ResumableStorage;
use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;
use Plugins\Storage\Infrastructure\Encryption\EncryptingResumableStorage;
use Plugins\Storage\Infrastructure\Encryption\EncryptingStorage;
use Plugins\Storage\Infrastructure\LocalStorageAdapter;
use Plugins\Storage\Provider;
use Tests\Unit\Plugins\Storage\Support\KeyedEncrypter;

/**
 * The plugin booted through the REAL kernel (BootPipeline, CliPipeline), so the
 * commands are resolved, configured from module.json/config and run the way
 * `hkm cli` runs them — not constructed by hand.
 *
 * Local disk only. No S3, no real cache server.
 */
final class GroundCliTest extends PluginGroundTestCase
{
    /**
     * ONE storage root and ONE env for the whole process, deliberately.
     *
     * The kernel's `config()` helper memoizes its Repository in a function-level
     * static, so the FIRST ground booted in a process fixes every config value for
     * every later one — a second ground with a different STORAGE_ROOT silently
     * reads the first's. (Measured: the failure looks like "the storage root does
     * not exist", a deleted directory from an earlier test.) Anything that needs
     * DIFFERENT config therefore runs in its own process, below.
     */
    private static ?string $sharedRoot = null;

    private string $root;

    /** @var array<string, string|bool|int> */
    private array $env = [];

    private ?EncryptionPort $port = null;

    private FrozenClock $clock;

    private FakeCache $cache;

    /** @var list<BootedGround> */
    private array $extra = [];

    protected function plugin(): string
    {
        return Provider::class;
    }

    protected function setUp(): void
    {
        parent::setUp();
        if (self::$sharedRoot === null) {
            self::$sharedRoot = sys_get_temp_dir() . '/psp-storage-ground-' . bin2hex(random_bytes(6));
            mkdir(self::$sharedRoot, 0775, true);
            $root = self::$sharedRoot;
            register_shutdown_function(function () use ($root): void {
                $this->deleteTree($root);
            });
        }
        $this->root  = self::$sharedRoot;
        $this->clock = new FrozenClock();
        $this->cache = new FakeCache($this->clock);

        $this->env = ['STORAGE_ROOT' => $this->root, 'STORAGE_ENCRYPT' => 'true', 'STORAGE_ENCRYPT_KEY_VERSION' => '2', 'STORAGE_MAX_PUT_BYTES' => '5000'];
        $this->port = new KeyedEncrypter([KeyedEncrypter::key('k2'), KeyedEncrypter::key('k1')]);
    }

    protected function tearDown(): void
    {
        parent::tearDown();
        // Empty it, keep the directory: the config in this process points at it.
        foreach (scandir($this->root) ?: [] as $entry) {
            if ($entry !== '.' && $entry !== '..') {
                $this->deleteTree($this->root . '/' . $entry);
            }
        }
    }

    protected function configure(PluginGround $ground): PluginGround
    {
        $ground = $ground->env($this->env)->port(CachePort::class, $this->cache)->port(ClockPort::class, $this->clock);

        return $this->port === null ? $ground : $ground->port(EncryptionPort::class, $this->port);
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

    /** Write objects the way an install on the OLD key (version "1") would have. */
    private function seedUnderOldKey(string ...$keys): void
    {
        $old = new EncryptingStorage(new LocalStorageAdapter($this->root), new KeyedEncrypter([KeyedEncrypter::key('k1')]), '1');
        foreach ($keys as $key) {
            $slash = strrpos($key, '/');
            $old->store("content of {$key}", $slash === false ? $key : substr($key, $slash + 1), $slash === false ? '' : substr($key, 0, $slash));
        }
    }

    /** @return array<string, string> key => sha1 of raw bytes, for "nothing changed" assertions */
    private function snapshot(): array
    {
        $out = [];
        $it  = new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($this->root, \FilesystemIterator::SKIP_DOTS));
        foreach ($it as $f) {
            $out[substr($f->getPathname(), strlen($this->root) + 1)] = sha1_file($f->getPathname());
        }
        ksort($out);

        return $out;
    }

    public function test_the_administrative_commands_are_registered_by_the_real_boot(): void
    {
        self::assertTrue($this->ground()->hasCommand('storage:rekey'));
        self::assertTrue($this->ground()->hasCommand('storage:uploads:purge'));
        self::assertTrue($this->ground()->hasCommand('storage:migrate'), 'the existing command is still there');
    }

    public function test_rekey_is_a_dry_run_by_default_and_writes_nothing(): void
    {
        $this->seedUnderOldKey('a.txt', 'docs/b.txt');
        $before = $this->snapshot();

        $result = $this->ground()->cli('storage:rekey');

        self::assertSame(0, $result->exitCode, $result->output());
        self::assertTrue($result->sees('Counting (dry run'), $result->output());
        self::assertTrue($result->sees('Needing work: 2'), $result->output());
        self::assertTrue($result->sees('Nothing was written'), $result->output());
        self::assertSame($before, $this->snapshot(), 'not one byte changed');
    }

    public function test_verify_decrypts_everything_and_still_writes_nothing(): void
    {
        $this->seedUnderOldKey('a.txt');
        $before = $this->snapshot();

        $result = $this->ground()->cli('storage:rekey', ['--verify']);

        self::assertSame(0, $result->exitCode, $result->output());
        self::assertTrue($result->sees('Verified: 1'), $result->output());
        self::assertSame($before, $this->snapshot());
    }

    public function test_commit_rewrites_and_a_second_run_finds_nothing_left(): void
    {
        $this->seedUnderOldKey('a.txt', 'docs/b.txt');

        $commit = $this->ground()->cli('storage:rekey', ['--commit']);
        self::assertSame(0, $commit->exitCode, $commit->output());
        self::assertTrue($commit->sees('Re-encrypted: 2'), $commit->output());

        $again = $this->ground()->cli('storage:rekey');
        self::assertTrue($again->sees('Needing work: 0'), $again->output());
        self::assertTrue($again->sees('Already under "2": 2'), $again->output());

        // The old key can now be dropped: the rewritten objects read with K2 alone.
        $retired = new EncryptingStorage(new LocalStorageAdapter($this->root), new KeyedEncrypter([KeyedEncrypter::key('k2')]), '2');
        self::assertSame('content of docs/b.txt', $retired->get('docs/b.txt'));
    }

    public function test_after_resumes_past_what_a_previous_run_reported(): void
    {
        $this->seedUnderOldKey('a.txt', 'b.txt', 'c.txt');

        $result = $this->ground()->cli('storage:rekey', ['--commit', '--after=a.txt']);

        self::assertSame(0, $result->exitCode, $result->output());
        self::assertTrue($result->sees('Re-encrypted: 2'), $result->output());

        $store = new EncryptingStorage(new LocalStorageAdapter($this->root), $this->port, '2');
        self::assertSame(\Plugins\Storage\Infrastructure\Encryption\ObjectState::Stale, $store->inspect('a.txt'), 'a.txt was before the resume point');
        self::assertSame(\Plugins\Storage\Infrastructure\Encryption\ObjectState::Current, $store->inspect('c.txt'));
    }

    public function test_a_prefix_limits_the_walk(): void
    {
        $this->seedUnderOldKey('a.txt', 'docs/b.txt');

        $result = $this->ground()->cli('storage:rekey', ['--prefix=docs']);

        self::assertTrue($result->sees('Needing work: 1'), $result->output());
    }

    public function test_the_hidden_chunk_directory_is_not_an_object(): void
    {
        $this->seedUnderOldKey('a.txt');
        mkdir($this->root . '/.resumable');
        file_put_contents($this->root . '/.resumable/' . str_repeat('a', 32) . '.part', 'half an upload');

        $result = $this->ground()->cli('storage:rekey');

        self::assertTrue($result->sees('Examined 1.'), $result->output());
    }

    public function test_an_undecryptable_object_fails_the_run_is_left_untouched_and_nothing_secret_is_printed(): void
    {
        $this->seedUnderOldKey('a.txt');
        $before = $this->snapshot();
        $this->port = new KeyedEncrypter([KeyedEncrypter::key('k2')]); // K1 retired too early

        $result = $this->ground()->cli('storage:rekey', ['--commit']);

        self::assertSame(1, $result->exitCode);
        self::assertTrue($result->sees('Failed: 1'), $result->output());
        self::assertSame($before, $this->snapshot(), 'a value that will not decrypt is never rewritten');
        self::assertStringNotContainsString(bin2hex(KeyedEncrypter::key('k1')), $result->output());
        self::assertStringNotContainsString(bin2hex(KeyedEncrypter::key('k2')), $result->output());
        self::assertStringNotContainsString('cannot decrypt', $result->output(), "the port's own text must not leak");
    }

    public function test_rekey_encrypts_legacy_plaintext_objects(): void
    {
        file_put_contents($this->root . '/legacy.txt', 'plain old file');

        $result = $this->ground()->cli('storage:rekey', ['--commit']);

        self::assertSame(0, $result->exitCode, $result->output());
        self::assertStringNotContainsString('plain old file', (string) file_get_contents($this->root . '/legacy.txt'));
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function test_rekey_with_encryption_off_explains_itself(): void
    {
        $this->env['STORAGE_ENCRYPT'] = 'false'; // own process: this config is the first in it

        $result = $this->ground()->cli('storage:rekey');

        self::assertSame(1, $result->exitCode);
        self::assertTrue($result->sees('STORAGE_ENCRYPT'), $result->output());
    }

    public function test_purge_counts_by_default_and_releases_with_commit(): void
    {
        $adapter = new LocalStorageAdapter($this->root, cache: $this->cache, uploadTtl: 86400, clock: $this->clock);
        $id = $adapter->createUpload('dead.bin');
        $adapter->appendChunk($id, 0, 'abc');
        $this->clock->travelSeconds(86400 + 120);

        $dry = $this->ground()->cli('storage:uploads:purge');
        self::assertTrue($dry->sees('Found 1'), $dry->output());
        self::assertCount(1, glob($this->root . '/.resumable/*.part') ?: []);

        $real = $this->ground()->cli('storage:uploads:purge', ['--commit']);
        self::assertTrue($real->sees('Released 1'), $real->output());
        self::assertSame([], glob($this->root . '/.resumable/*.part') ?: []);
    }

    // ── Provider::fromConfig — encryption fails CLOSED ───────────────────────

    public function test_encryption_on_with_no_encryption_port_refuses_to_build_rather_than_storing_plaintext(): void
    {
        $this->ground()->cli('storage:rekey', ['--help']); // activates the ground (config + env)

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('Refusing to store plaintext');
        Provider::fromConfig(cache: $this->cache, encryption: null);
    }

    public function test_the_configured_storage_is_encrypting_and_resumable_only_when_it_can_be(): void
    {
        $this->ground()->cli('storage:rekey', ['--help']);

        $withCache = Provider::fromConfig(cache: $this->cache, encryption: $this->port);
        self::assertInstanceOf(EncryptingResumableStorage::class, $withCache);
        self::assertSame('2', $withCache->keyVersion());

        $noCache = Provider::fromConfig(cache: null, encryption: $this->port);
        self::assertInstanceOf(EncryptingStorage::class, $noCache);
        self::assertNotInstanceOf(ResumableStorage::class, $noCache, 'no cache, no sessions, so it must not claim resumability');
    }

    public function test_under_encryption_the_put_limit_counts_plaintext_not_ciphertext(): void
    {
        $this->ground()->cli('storage:rekey', ['--help']);
        $storage = Provider::fromConfig(cache: $this->cache, encryption: $this->port);

        // 4000 plaintext bytes become ~7200 of ciphertext. If the INNER adapter
        // carried the 5000-byte limit this would be refused although the caller
        // is within it.
        $storage->store(str_repeat('a', 4000), 'ok.bin');
        self::assertSame(str_repeat('a', 4000), $storage->get('ok.bin'));

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('limit');
        $storage->store(str_repeat('a', 5001), 'big.bin');
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function test_the_s3_driver_also_hands_the_put_limit_to_the_decorator_when_encrypting(): void
    {
        $this->env = [
            'STORAGE_DRIVER' => 's3', 'STORAGE_S3_BUCKET' => 'bkt', 'STORAGE_S3_REGION' => 'us-east-1',
            'STORAGE_S3_KEY' => 'AKIATEST', 'STORAGE_S3_SECRET' => 'shh',
            'STORAGE_ENCRYPT' => 'true', 'STORAGE_MAX_PUT_BYTES' => '5000',
        ];
        $this->ground()->cli('storage:rekey', ['--help']);

        $storage = Provider::fromConfig(cache: $this->cache, encryption: $this->port);

        self::assertInstanceOf(EncryptingResumableStorage::class, $storage, 'S3 is resumable and a cache was given');
        $inner = (new \ReflectionProperty(EncryptingStorage::class, 'inner'))->getValue($storage);
        self::assertInstanceOf(\Plugins\Storage\Infrastructure\S3StorageAdapter::class, $inner);
        self::assertSame(0, (new \ReflectionProperty($inner, 'maxPutBytes'))->getValue($inner), 'ciphertext is ~1.8x; the inner limit must not apply');
        self::assertSame(5000, (new \ReflectionProperty(EncryptingStorage::class, 'maxPutBytes'))->getValue($storage));
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function test_with_encryption_off_the_plain_adapter_is_resumable_given_a_cache(): void
    {
        $this->env['STORAGE_ENCRYPT'] = 'false';
        $this->ground()->cli('storage:rekey', ['--help']);

        $storage = Provider::fromConfig(cache: $this->cache);

        self::assertInstanceOf(LocalStorageAdapter::class, $storage);
        self::assertInstanceOf(ResumableStorage::class, $storage);
    }
}

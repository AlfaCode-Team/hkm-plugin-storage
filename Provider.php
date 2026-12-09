<?php

declare(strict_types=1);

namespace Plugins\Storage;

use AlfacodeTeam\PhpServicePlatform\Kernel\Contracts\ModuleContract;
use AlfacodeTeam\PhpServicePlatform\Kernel\Container\ModuleContainer;
use AlfacodeTeam\PhpServicePlatform\Kernel\Events\EventBus;
use AlfacodeTeam\PhpServicePlatform\Kernel\Pipelines\Cli\CliPipeline;
use AlfacodeTeam\PhpServicePlatform\Kernel\Pipelines\Http\HttpPipeline;
use AlfacodeTeam\PhpServicePlatform\Kernel\Pipelines\Worker\WorkerPipeline;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\CachePort;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\ClockPort;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\EncryptionPort;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\ResumableStorage;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\StoragePort;
use Plugins\Storage\Infrastructure\Cli\MigrateToS3Command;
use Plugins\Storage\Infrastructure\Cli\PurgeUploadsCommand;
use Plugins\Storage\Infrastructure\Cli\RekeyCommand;
use Plugins\Storage\Infrastructure\Encryption\EncryptingResumableStorage;
use Plugins\Storage\Infrastructure\Encryption\EncryptingStorage;
use Plugins\Storage\Infrastructure\Encryption\LocalObjectLister;
use Plugins\Storage\Infrastructure\Encryption\ObjectLister;
use Plugins\Storage\Infrastructure\Encryption\S3ObjectLister;
use Plugins\Storage\Infrastructure\LocalStorageAdapter;
use Plugins\Storage\Infrastructure\S3StorageAdapter;

/**
 * Storage plugin — local-disk adapter for the kernel StoragePort.
 *
 * Binds StoragePort to a LocalStorageAdapter (or S3) built from env, but ONLY when
 * STORAGE_ROOT is set and no other StoragePort is already bound, so projects
 * that wire S3/another disk in withPorts() are left untouched (mirrors the
 * Mail/Crypto guard pattern).
 *
 * ACTIVATION: this is an ON-DEMAND module. A module whose routes use storage
 * must declare it in module.json so it joins the request graph:
 *   { "requires": ["storage.local"] }
 */
final class Provider implements ModuleContract
{
    public function solves(): string
    {
        return 'storage.local';
    }

    /** @return list<class-string> */
    public function requires(): array
    {
        return [];
    }

    /** @return list<class-string> */
    public function exposes(): array
    {
        return [StoragePort::class];
    }

    public function register(ModuleContainer $container): void
    {
        if ($container->has(StoragePort::class)) {
            return; // a project already provided StoragePort
        }
        if (!self::isConfigured()) {
            return; // the selected driver is not configured — leave unbound
        }

        $container->singleton(StoragePort::class, static fn(): StoragePort => self::fromConfig(
            cache:      self::optionalPort($container, CachePort::class),
            encryption: self::optionalPort($container, EncryptionPort::class),
            clock:      self::optionalPort($container, ClockPort::class),
        ));
    }

    /**
     * @template T of object
     * @param class-string<T> $port
     * @return ?T
     */
    private static function optionalPort(ModuleContainer $container, string $port): ?object
    {
        if (!$container->has($port)) {
            return null;
        }

        try {
            return $container->make($port);
        } catch (\Throwable) {
            return null; // the caller decides whether its absence is fatal
        }
    }

    /**
     * Whether the selected driver has what it needs: a bucket for 's3', a root
     * for 'local' (any other driver value selects local, as it always has).
     */
    public static function isConfigured(): bool
    {
        return (string) storage_config('driver', 'local') === 's3'
            ? (string) storage_config('s3.bucket', '') !== ''
            : (string) storage_config('local.root', '') !== '';
    }

    /**
     * The StoragePort this plugin's configuration describes.
     *
     * Public for a caller with no request container to register into — a
     * project binding the port app-wide in withPorts() so CLI commands, queue
     * workers and routes that never declare storage.local all share one
     * adapter. Building it here instead of in the project keeps the
     * config-to-adapter mapping in one place.
     *
     * $cache is where resumable-upload sessions live; without one the adapter
     * still works but createUpload() throws. $encryption is REQUIRED when
     * STORAGE_ENCRYPT is on — and its absence is an error, never a quiet fall
     * back to storing plaintext.
     *
     * @throws \RuntimeException when the selected driver is not configured (see isConfigured()),
     *                           or encryption is on and no EncryptionPort was given
     */
    public static function fromConfig(
        ?CachePort $cache = null,
        ?EncryptionPort $encryption = null,
        ?ClockPort $clock = null,
    ): StoragePort {
        if (!self::isConfigured()) {
            throw new \RuntimeException(
                'Storage: the selected driver is not configured — set STORAGE_S3_BUCKET (s3) or STORAGE_ROOT (local).',
            );
        }

        $encrypt = (bool) storage_config('encryption.enabled', false);
        if ($encrypt && $encryption === null) {
            throw new \RuntimeException(
                'Storage: STORAGE_ENCRYPT is on but no EncryptionPort is available. Declare "crypto.services" in the '
                . 'consuming module\'s requires[], or bind an EncryptionPort in withPorts(). Refusing to store plaintext.',
            );
        }

        $maxGetBytes = (int) storage_config('max_get_bytes', 16 * 1024 * 1024);
        $maxPutBytes = (int) storage_config('max_put_bytes', 0);
        $ttl         = (int) storage_config('uploads.ttl', 86400);

        // Under encryption the inner adapter holds CIPHERTEXT (about 1.8x larger),
        // so the plaintext put-limit is enforced by the decorator, not here.
        $inner = (string) storage_config('driver', 'local') === 's3'
            ? self::s3FromConfig($cache, $clock, $encrypt ? 0 : $maxPutBytes)
            : new LocalStorageAdapter(
                root:        (string) storage_config('local.root', ''),
                urlBase:     (string) storage_config('local.url_base', ''),
                urlSecret:   (string) storage_config('local.url_secret', ''),
                maxGetBytes: $maxGetBytes,
                maxPutBytes: $encrypt ? 0 : $maxPutBytes,
                cache:       $cache,
                uploadTtl:   $ttl,
                clock:       $clock,
            );

        return $encrypt ? self::encrypted($inner, $encryption, $cache, $maxGetBytes, $maxPutBytes, $ttl) : $inner;
    }

    /**
     * $inner wrapped in the encrypting decorator the configuration describes —
     * the resumable flavour only when $inner can resume AND there is a cache to
     * keep sessions in, so `instanceof ResumableStorage` never overpromises.
     */
    private static function encrypted(
        StoragePort $inner,
        EncryptionPort $encryption,
        ?CachePort $cache,
        int $maxGetBytes,
        int $maxPutBytes,
        int $ttl,
    ): EncryptingStorage {
        $version   = (string) storage_config('encryption.key_version', '1');
        $plaintext = (bool) storage_config('encryption.plaintext_reads', false);

        if ($inner instanceof ResumableStorage && $cache !== null) {
            return new EncryptingResumableStorage($inner, $encryption, $version, $cache, $ttl, $maxGetBytes, $maxPutBytes, $plaintext);
        }

        return new EncryptingStorage($inner, $encryption, $version, $maxGetBytes, $maxPutBytes, $plaintext);
    }

    /**
     * The S3 adapter from the s3 section of the config, whatever STORAGE_DRIVER
     * currently selects — storage:migrate fills the bucket BEFORE the switch.
     *
     * @throws \RuntimeException when STORAGE_S3_BUCKET is not set
     */
    public static function s3FromConfig(?CachePort $cache = null, ?ClockPort $clock = null, ?int $maxPutBytes = null): S3StorageAdapter
    {
        $bucket = (string) storage_config('s3.bucket', '');
        if ($bucket === '') {
            throw new \RuntimeException('Storage: STORAGE_S3_BUCKET is not set.');
        }

        $retries  = storage_config('s3.retries');
        $checksum = storage_config('s3.checksum');

        return S3StorageAdapter::fromConfig(
            bucket:         $bucket,
            region:         (string) storage_config('s3.region', 'us-east-1'),
            key:            (string) storage_config('s3.key', ''),
            secret:         (string) storage_config('s3.secret', ''),
            endpoint:       storage_config('s3.endpoint'),
            usePathStyle:   (bool) storage_config('s3.use_path_style', false),
            maxGetBytes:    (int) storage_config('max_get_bytes', 16 * 1024 * 1024),
            maxPutBytes:    $maxPutBytes ?? (int) storage_config('max_put_bytes', 0),
            connectTimeout: (int) storage_config('s3.connect_timeout', 10),
            timeout:        (int) storage_config('s3.timeout', 30),
            retries:        $retries === null ? null : (int) $retries,
            sendAcl:        (bool) storage_config('s3.send_acl', true),
            checksumMode:   $checksum === null ? null : (string) $checksum,
            cache:          $cache,
            uploadTtl:      (int) storage_config('uploads.ttl', 86400),
            clock:          $clock,
        );
    }

    /** The lister for whichever driver is selected — what storage:rekey walks. */
    public static function listerFromConfig(): ObjectLister
    {
        if ((string) storage_config('driver', 'local') === 's3') {
            $adapter = self::s3FromConfig();
            $ref     = new \ReflectionProperty($adapter, 'client');

            return new S3ObjectLister($ref->getValue($adapter), (string) storage_config('s3.bucket', ''));
        }

        return new LocalObjectLister((string) storage_config('local.root', ''));
    }

    public function boot(HttpPipeline $http, CliPipeline $cli, WorkerPipeline $worker, EventBus $events): void
    {
        // storage:migrate — copy the local disk into the bucket ahead of the
        // switch to STORAGE_DRIVER=s3. Deferred so only a CLI process builds it;
        // the S3 client itself is built only when the command runs.
        $cli->defer(static function (CliPipeline $cli): void {
            $cli->command(new MigrateToS3Command(
                sourceRoot: static fn(): string => (string) storage_config('local.root', ''),
                target:     static fn(): StoragePort => self::s3FromConfig(),
            ));
        });

        // storage:rekey / storage:uploads:purge — administrative, so they are
        // built on the CLI path only. The EncryptionPort and CachePort come from
        // the app-lifetime container the CLI shares, not a request scope.
        $cli->defer(static function (CliPipeline $cli): void {
            $core = $cli->container();

            $cli->command(new RekeyCommand(
                storage: static function () use ($core): EncryptingStorage {
                    $storage = self::fromConfig(
                        cache:      $core->has(CachePort::class) ? $core->make(CachePort::class) : null,
                        encryption: $core->has(EncryptionPort::class) ? $core->make(EncryptionPort::class) : null,
                    );
                    if (!$storage instanceof EncryptingStorage) {
                        throw new \RuntimeException('Storage: STORAGE_ENCRYPT is off, so there is nothing to re-encrypt.');
                    }

                    return $storage;
                },
                lister: static fn(): ObjectLister => self::listerFromConfig(),
            ));

            $cli->command(new PurgeUploadsCommand(
                target: static fn(): object => (string) storage_config('driver', 'local') === 's3'
                    ? self::s3FromConfig()
                    : new LocalStorageAdapter(
                        root:      (string) storage_config('local.root', ''),
                        uploadTtl: (int) storage_config('uploads.ttl', 86400),
                    ),
            ));
        });
    }
}

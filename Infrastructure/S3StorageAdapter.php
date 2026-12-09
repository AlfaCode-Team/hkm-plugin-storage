<?php

declare(strict_types=1);

namespace Plugins\Storage\Infrastructure;

use Aws\CommandInterface;
use Aws\Exception\AwsException;
use Aws\Middleware;
use Aws\S3\S3Client;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\CachePort;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\ClockPort;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\RangeReadableStorage;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\ResumableStorage;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\StoragePort;
use Plugins\Storage\Infrastructure\Upload\UploadSessions;
use League\Flysystem\Filesystem;
use League\Flysystem\AwsS3V3\AwsS3V3Adapter;
use League\Flysystem\Visibility;
use League\Flysystem\FilesystemException;
use Psr\Http\Message\StreamInterface;

/**
 * S3-compatible StoragePort adapter (AWS S3, DigitalOcean Spaces, Cloudflare R2,
 * MinIO, Scaleway, MEGA S4, …) built on the secure, maintained
 * league/flysystem-aws-s3-v3 package (0 security advisories).
 *
 * Sibling to LocalStorageAdapter — selected by STORAGE_DRIVER=s3. The rest of
 * the framework depends only on the StoragePort interface, so swapping the disk
 * for a bucket changes nothing upstream.
 *
 * temporaryUrl() delegates to the SDK's native pre-signed URL (real, verifiable
 * S3 expiry) rather than the HMAC scheme the local adapter must synthesise.
 *
 * get() bounds its read against $maxGetBytes exactly like LocalStorageAdapter —
 * league/flysystem buffers the whole object in $fs->read(), so an unbounded S3
 * object is the same OOM primitive over a network read that it is over a local
 * one. store()/storeStream() bound the write side against $maxPutBytes the same
 * way (0 = unlimited, the backward-compatible default for both).
 *
 * RANGE READS. readStream() returns the GetObject body, a network stream that
 * can neither be fstat'ed nor seeked, so a consumer honouring `Range` could only
 * ever send the whole object. size() and readRange() (RangeReadableStorage) give
 * it a HEAD and a `Range:` GET instead.
 *
 * RESUMABLE UPLOADS (ResumableStorage) map onto S3 MULTIPART UPLOAD: createUpload()
 * is CreateMultipartUpload, each chunk is one UploadPart (part number = the
 * chunk's position in the sequence), completeUpload() is CompleteMultipartUpload
 * over the parts S3 itself reports via ListParts. Two consequences a caller must
 * know:
 *
 *   - every chunk except the last must be at least 5 MiB (S3's own rule). With a
 *     declared total this adapter refuses a short chunk immediately; without one
 *     S3 only refuses at completion, after everything has been sent.
 *   - an UNFINISHED multipart upload is billed storage that no listing shows. The
 *     session TTL (CachePort) forgets the session but cannot reach the bucket, so
 *     pair it with a bucket lifecycle rule (AbortIncompleteMultipartUpload) and/or
 *     run purgeAbandoned().
 */
final class S3StorageAdapter implements StoragePort, RangeReadableStorage, ResumableStorage
{
    /** The checksum modes the AWS SDK accepts for request calculation and response validation. */
    private const CHECKSUM_MODES = ['when_supported', 'when_required'];

    /** S3 allows at most this many parts in one multipart upload. */
    private const MAX_PARTS = 10_000;

    /** Slack, in seconds, before purgeAbandoned() treats an upload as dead. */
    private const PURGE_GRACE = 60;

    private readonly Filesystem $fs;

    private readonly ?UploadSessions $sessions;

    /**
     * @param int $maxGetBytes 0 falls back to a 16 MiB safety cap.
     * @param int $maxPutBytes 0 = unlimited. Also bounds a resumable upload's total.
     * @param ?CachePort $cache Where resumable-upload sessions live; null leaves
     *                         the ResumableStorage methods throwing.
     * @param int $uploadTtl   Seconds an upload session survives without a chunk.
     * @param int $minPartBytes S3's minimum size of a non-final part (5 MiB). Lower
     *                         it only for a compatible provider that documents a
     *                         smaller minimum.
     */
    public function __construct(
        private readonly S3Client $client,
        private readonly string $bucket,
        private readonly int $maxGetBytes = 16 * 1024 * 1024,
        private readonly int $maxPutBytes = 0,
        ?CachePort $cache = null,
        private readonly int $uploadTtl = 86400,
        private readonly ?ClockPort $clock = null,
        private readonly int $minPartBytes = 5 * 1024 * 1024,
    ) {
        $this->fs       = new Filesystem(new AwsS3V3Adapter($client, $bucket));
        $this->sessions = $cache === null ? null : new UploadSessions($cache, $uploadTtl, 'storage.upload.s3');
    }

    /**
     * Build the S3Client alone, without wrapping it in an adapter.
     *
     * Split out of fromConfig() so a caller that wants the client to OUTLIVE a
     * single request — a project binding StoragePort itself in
     * bootstrap/base.php withPorts() to get persistent connections across
     * requests, instead of this plugin's per-request on-demand binding — can
     * build and cache it without duplicating the config-to-SDK-options mapping.
     *
     * $endpoint/$usePathStyle support non-AWS, S3-compatible providers (Spaces,
     * R2, MinIO, MEGA S4). Static credentials are passed ONLY when an explicit
     * key is supplied. When $key is empty the 'credentials' entry is omitted
     * entirely so the AWS SDK's default provider chain (IAM instance/task roles,
     * env vars, SSO, ~/.aws) takes over — the standard EC2/ECS/EKS production
     * setup. Passing empty-string credentials would override and break that
     * chain.
     *
     * $connectTimeout/$timeout are seconds. Left unset, the AWS SDK applies NO
     * timeout at all (Guzzle's own default is "wait forever") unless an AWS
     * config profile happens to set one — a hung TCP connection to S3, or to a
     * misconfigured/unreachable custom $endpoint, would then block the request
     * (or a Swoole worker/coroutine) indefinitely. $retries is left unset by
     * default (null) so the SDK's own retry/backoff provider decides — that is
     * more sophisticated than a flat count and shouldn't be second-guessed
     * without an operator opting in.
     *
     * COMPATIBLE PROVIDERS THAT ARE NOT QUITE S3
     * ------------------------------------------
     * $sendAcl = false removes the `ACL` parameter from every command before it
     * is serialised. Flysystem sets it on EVERY write (`private` when nothing
     * else is asked for), and some providers do not implement object ACLs at
     * all — MEGA S4 lists `x-amz-acl` as unsupported on PutObject and
     * CreateMultipartUpload. It is a client middleware rather than an adapter
     * option because Flysystem offers no way to omit the ACL: its visibility
     * converter must return a string, and the SDK skips a parameter only when it
     * is null. With it off, `$visibility` has no effect on the object — access is
     * whatever the bucket grants, which for these providers is private.
     *
     * $checksumMode sets both `request_checksum_calculation` and
     * `response_checksum_validation`. The SDK defaults to `when_supported`,
     * which adds `x-amz-checksum-crc32` to single-part uploads; providers that
     * reject those headers need `when_required`. Null keeps the SDK default.
     */
    public static function buildClient(
        string $region,
        string $key,
        string $secret,
        ?string $endpoint = null,
        bool $usePathStyle = false,
        int $connectTimeout = 10,
        int $timeout = 30,
        ?int $retries = null,
        bool $sendAcl = true,
        ?string $checksumMode = null,
    ): S3Client {
        $config = [
            'version' => 'latest',
            'region'  => $region,
            'http'    => [
                'connect_timeout' => $connectTimeout,
                'timeout'         => $timeout,
            ],
        ];
        if ($key !== '') {
            $config['credentials'] = ['key' => $key, 'secret' => $secret];
        }
        if ($endpoint !== null && $endpoint !== '') {
            $config['endpoint']                 = $endpoint;
            $config['use_path_style_endpoint']  = $usePathStyle;
        }
        if ($retries !== null) {
            $config['retries'] = $retries;
        }
        if ($checksumMode !== null) {
            if (!\in_array($checksumMode, self::CHECKSUM_MODES, true)) {
                throw new \InvalidArgumentException(sprintf(
                    'Storage(S3): checksum mode [%s] is not one of: %s.',
                    $checksumMode,
                    implode(', ', self::CHECKSUM_MODES),
                ));
            }
            $config['request_checksum_calculation'] = $checksumMode;
            $config['response_checksum_validation'] = $checksumMode;
        }

        $client = new S3Client($config);

        if (!$sendAcl) {
            $client->getHandlerList()->appendInit(
                Middleware::mapCommand(static function (CommandInterface $command): CommandInterface {
                    unset($command['ACL']);

                    return $command;
                }),
                'storage-omit-acl',
            );
        }

        return $client;
    }

    /** Build the adapter from configuration — see buildClient() for the SDK options. */
    public static function fromConfig(
        string $bucket,
        string $region,
        string $key,
        string $secret,
        ?string $endpoint = null,
        bool $usePathStyle = false,
        int $maxGetBytes = 16 * 1024 * 1024,
        int $maxPutBytes = 0,
        int $connectTimeout = 10,
        int $timeout = 30,
        ?int $retries = null,
        bool $sendAcl = true,
        ?string $checksumMode = null,
        ?CachePort $cache = null,
        int $uploadTtl = 86400,
        ?ClockPort $clock = null,
    ): self {
        return new self(
            self::buildClient(
                $region,
                $key,
                $secret,
                $endpoint,
                $usePathStyle,
                $connectTimeout,
                $timeout,
                $retries,
                $sendAcl,
                $checksumMode,
            ),
            $bucket,
            $maxGetBytes,
            $maxPutBytes,
            $cache,
            $uploadTtl,
            $clock,
        );
    }

    public function store(string $contents, string $filename, string $path = '', string $visibility = 'private'): string
    {
        if ($this->maxPutBytes > 0 && strlen($contents) > $this->maxPutBytes) {
            throw new \RuntimeException(sprintf(
                'Storage(S3): content for [%s] is %d bytes, over the %d-byte store() limit. Use storeStream().',
                $filename,
                strlen($contents),
                $this->maxPutBytes,
            ));
        }

        $key = $this->join($path, $filename);
        try {
            $this->fs->write($key, $contents, [
                'visibility' => $visibility === 'public' ? Visibility::PUBLIC : Visibility::PRIVATE,
            ]);
        } catch (FilesystemException $e) {
            throw new \RuntimeException("Storage(S3): unable to store [{$key}]: {$e->getMessage()}", previous: $e);
        }
        return $key;
    }

    public function storeStream($resource, string $filename, string $path = '', string $visibility = 'private'): string
    {
        if (!is_resource($resource)) {
            throw new \InvalidArgumentException('Storage(S3): storeStream expects a readable resource.');
        }

        // Best-effort: only catches a seekable, size-known resource (a real
        // file handle). A non-seekable stream (e.g. php://input on a chunked
        // upload) has no stat to check up front — S3's own multipart upload
        // does not buffer it in PHP memory either way, so this is a quota/cost
        // guard, not the OOM guard storeStream() needs on the local driver.
        if ($this->maxPutBytes > 0) {
            $stat = @fstat($resource);
            if ($stat !== false && $stat['size'] > $this->maxPutBytes) {
                throw new \RuntimeException(sprintf(
                    'Storage(S3): stream for [%s] is %d bytes, over the %d-byte storeStream() limit.',
                    $filename,
                    $stat['size'],
                    $this->maxPutBytes,
                ));
            }
        }

        $key = $this->join($path, $filename);
        try {
            $this->fs->writeStream($key, $resource, [
                'visibility' => $visibility === 'public' ? Visibility::PUBLIC : Visibility::PRIVATE,
            ]);
        } catch (FilesystemException $e) {
            throw new \RuntimeException("Storage(S3): unable to store [{$key}]: {$e->getMessage()}", previous: $e);
        }
        return $key;
    }

    public function get(string $path): string
    {
        try {
            if ($this->maxGetBytes > 0) {
                $size = $this->fs->fileSize($path);
                if ($size > $this->maxGetBytes) {
                    throw new \RuntimeException(sprintf(
                        'Storage(S3): file [%s] is %d bytes, over the %d-byte get() limit. Use readStream().',
                        $path,
                        $size,
                        $this->maxGetBytes,
                    ));
                }
            }
            return $this->fs->read($path);
        } catch (FilesystemException $e) {
            throw new \RuntimeException("Storage(S3): unable to read [{$path}]: {$e->getMessage()}", previous: $e);
        }
    }

    /** Byte size of a stored object without reading it (a HEAD request). */
    public function size(string $path): int
    {
        try {
            return $this->fs->fileSize($path);
        } catch (FilesystemException $e) {
            throw new \RuntimeException("Storage(S3): unable to stat [{$path}]: {$e->getMessage()}", previous: $e);
        }
    }

    /**
     * Adapter-native extra — not part of StoragePort, so a caller depending on
     * the port alone cannot use it.
     */
    public function lastModified(string $path): int
    {
        try {
            return $this->fs->lastModified($path);
        } catch (FilesystemException $e) {
            throw new \RuntimeException("Storage(S3): unable to stat [{$path}]: {$e->getMessage()}", previous: $e);
        }
    }

    /** @see lastModified() — same adapter-native-extra caveat applies. */
    public function mimeType(string $path): string
    {
        try {
            return $this->fs->mimeType($path);
        } catch (FilesystemException $e) {
            throw new \RuntimeException("Storage(S3): unable to stat [{$path}]: {$e->getMessage()}", previous: $e);
        }
    }

    public function readStream(string $path)
    {
        try {
            return $this->fs->readStream($path);
        } catch (FilesystemException $e) {
            throw new \RuntimeException("Storage(S3): unable to read [{$path}]: {$e->getMessage()}", previous: $e);
        }
    }

    /**
     * A `Range:` GET. The body ends exactly at the range, which the contract
     * permits but does not promise — callers still bound their own reads.
     */
    public function readRange(string $path, int $offset, ?int $length = null)
    {
        if ($offset < 0) {
            throw new \InvalidArgumentException('Storage(S3): readRange offset must not be negative.');
        }
        if ($length !== null && $length < 1) {
            throw new \InvalidArgumentException('Storage(S3): readRange length must be at least 1.');
        }

        $range = 'bytes=' . $offset . '-' . ($length === null ? '' : (string) ($offset + $length - 1));

        try {
            $result = $this->client->execute($this->client->getCommand('GetObject', [
                'Bucket' => $this->bucket,
                'Key'    => ltrim($path, '/'),
                'Range'  => $range,
                '@http'  => ['stream' => true],
            ]));
        } catch (\Throwable $e) {
            throw new \RuntimeException("Storage(S3): unable to read [{$path}] {$range}: {$e->getMessage()}", previous: $e);
        }

        $body     = $result['Body'] ?? null;
        $resource = $body instanceof StreamInterface ? $body->detach() : null;
        if (!\is_resource($resource)) {
            throw new \RuntimeException("Storage(S3): unable to read [{$path}] {$range}: the response body is not a stream.");
        }

        return $resource;
    }

    // ── Resumable uploads (S3 multipart) ─────────────────────────────────────

    public function createUpload(string $filename, string $path = '', ?int $totalSize = null, string $visibility = 'private'): string
    {
        $sessions = $this->sessions();

        if ($totalSize !== null && $totalSize < 0) {
            throw new \InvalidArgumentException('Storage(S3): the declared upload size must not be negative.');
        }
        if (trim($filename, '/') === '') {
            throw new \InvalidArgumentException('Storage(S3): an upload needs a filename.');
        }
        if ($totalSize !== null && $this->maxPutBytes > 0 && $totalSize > $this->maxPutBytes) {
            throw new \RuntimeException(sprintf(
                'Storage(S3): the declared upload size of %d bytes is over the %d-byte limit.',
                $totalSize,
                $this->maxPutBytes,
            ));
        }
        if ($totalSize !== null && $totalSize > self::MAX_PARTS * 5 * 1024 * 1024 * 1024) {
            throw new \RuntimeException('Storage(S3): the declared upload size exceeds what a multipart upload can hold.');
        }

        $key = $this->join($path, $filename);

        try {
            $result = $this->client->createMultipartUpload([
                'Bucket' => $this->bucket,
                'Key'    => $key,
                'ACL'    => $visibility === 'public' ? 'public-read' : 'private',
            ]);
        } catch (\Throwable $e) {
            throw new \RuntimeException("Storage(S3): unable to start an upload of [{$key}]: {$e->getMessage()}", previous: $e);
        }

        $s3Id = (string) ($result['UploadId'] ?? '');
        if ($s3Id === '') {
            throw new \RuntimeException("Storage(S3): the bucket returned no upload id for [{$key}].");
        }

        return $sessions->create([
            'v'        => 1,
            'key'      => $key,
            's3'       => $s3Id,
            'total'    => $totalSize,
            'received' => 0,
            'parts'    => 0,
        ]);
    }

    public function appendChunk(string $uploadId, int $offset, string $chunk): int
    {
        $sessions = $this->sessions();

        return $sessions->exclusive($uploadId, function () use ($sessions, $uploadId, $offset, $chunk): int {
            $state  = $this->session($uploadId);
            $length = \strlen($chunk);

            if (!UploadSessions::admit($state, $offset, $length, $this->maxPutBytes)) {
                $sessions->save($uploadId, $state); // a retry: the client is alive

                return $state['received'];
            }

            $number = $state['parts'] + 1;
            if ($number > self::MAX_PARTS) {
                throw new \InvalidArgumentException(sprintf(
                    'Storage(S3): an upload can have at most %d chunks; use larger chunks.',
                    self::MAX_PARTS,
                ));
            }

            // Fail NOW rather than at completion. S3 enforces the minimum only when
            // the parts are stitched, after the client has sent every byte.
            $after  = $state['received'] + $length;
            $isLast = $state['total'] !== null && $after === $state['total'];
            if (!$isLast && $length < $this->minPartBytes && $state['total'] !== null) {
                throw new \InvalidArgumentException(sprintf(
                    'Storage(S3): every chunk except the last must be at least %d bytes (this one is %d).',
                    $this->minPartBytes,
                    $length,
                ));
            }

            try {
                // Re-sending a part number REPLACES that part, so a retry after a
                // crash between this call and the session save is harmless.
                $this->client->uploadPart([
                    'Bucket'     => $this->bucket,
                    'Key'        => $state['key'],
                    'UploadId'   => $state['s3'],
                    'PartNumber' => $number,
                    'Body'       => $chunk,
                ]);
            } catch (\Throwable $e) {
                throw $this->translate($e, "upload a chunk of [{$state['key']}]", $uploadId);
            }

            $state['received'] = $after;
            $state['parts']    = $number;
            $sessions->save($uploadId, $state);

            return $after;
        });
    }

    public function uploadedBytes(string $uploadId): int
    {
        $this->sessions();

        return $this->session($uploadId)['received'];
    }

    public function completeUpload(string $uploadId): string
    {
        $sessions = $this->sessions();

        return $sessions->exclusive($uploadId, function () use ($sessions, $uploadId): string {
            $state = $this->session($uploadId);

            if ($state['total'] !== null && $state['received'] !== $state['total']) {
                throw new \InvalidArgumentException(sprintf(
                    'Storage(S3): the upload has %d of its declared %d bytes; send the rest before completing it.',
                    $state['received'],
                    $state['total'],
                ));
            }
            if ($state['parts'] < 1) {
                throw new \InvalidArgumentException('Storage(S3): nothing has been uploaded yet.');
            }

            try {
                // The bucket's own account of the parts, not the cache's: it is the
                // ETags S3 holds that CompleteMultipartUpload must name.
                $parts = [];
                $bytes = 0;
                $marker = null;
                do {
                    $args = [
                        'Bucket'   => $this->bucket,
                        'Key'      => $state['key'],
                        'UploadId' => $state['s3'],
                    ];
                    if ($marker !== null) {
                        $args['PartNumberMarker'] = $marker;
                    }
                    $page = $this->client->listParts($args);
                    foreach ($page['Parts'] ?? [] as $part) {
                        $parts[] = ['PartNumber' => (int) $part['PartNumber'], 'ETag' => (string) $part['ETag']];
                        $bytes  += (int) $part['Size'];
                    }
                    $truncated = (bool) ($page['IsTruncated'] ?? false);
                    $marker    = $truncated ? (int) $page['NextPartNumberMarker'] : null;
                } while ($truncated);

                if (\count($parts) !== $state['parts'] || $bytes !== $state['received']) {
                    throw new \RuntimeException(sprintf(
                        'Storage(S3): the bucket holds %d part(s) / %d bytes but the session recorded %d / %d.',
                        \count($parts),
                        $bytes,
                        $state['parts'],
                        $state['received'],
                    ));
                }

                usort($parts, static fn(array $a, array $b): int => $a['PartNumber'] <=> $b['PartNumber']);

                $this->client->completeMultipartUpload([
                    'Bucket'          => $this->bucket,
                    'Key'             => $state['key'],
                    'UploadId'        => $state['s3'],
                    'MultipartUpload' => ['Parts' => $parts],
                ]);
            } catch (\Throwable $e) {
                throw $this->translate($e, "complete the upload of [{$state['key']}]", $uploadId);
            }

            $sessions->forget($uploadId);

            return $state['key'];
        });
    }

    public function abortUpload(string $uploadId): void
    {
        $sessions = $this->sessions();

        if (!UploadSessions::isValidId($uploadId)) {
            return;
        }

        try {
            $state = $sessions->load($uploadId);
        } catch (\RuntimeException) {
            // Already gone. The bucket-side upload, if any, is now only reachable
            // through purgeAbandoned() / a lifecycle rule — we no longer hold its id.
            return;
        }

        try {
            $this->client->abortMultipartUpload([
                'Bucket'   => $this->bucket,
                'Key'      => $state['key'],
                'UploadId' => $state['s3'],
            ]);
        } catch (AwsException $e) {
            if ($e->getAwsErrorCode() !== 'NoSuchUpload') {
                throw new \RuntimeException("Storage(S3): unable to abort the upload of [{$state['key']}]: {$e->getMessage()}", previous: $e);
            }
        } catch (\Throwable $e) {
            throw new \RuntimeException("Storage(S3): unable to abort the upload of [{$state['key']}]: {$e->getMessage()}", previous: $e);
        }

        $sessions->forget($uploadId);
    }

    /**
     * Abort every multipart upload in the bucket that was started longer ago than
     * the session TTL. Returns how many were aborted (or, with $dryRun, would be).
     *
     * The session TTL can only forget the SESSION. The parts of an unfinished
     * multipart upload stay in the bucket, are billed, and appear in no object
     * listing — and once the session is gone this adapter no longer knows the
     * upload id to abort them with. This sweep lists them from the bucket instead.
     * It is the same thing a bucket lifecycle rule (AbortIncompleteMultipartUpload)
     * does; prefer the rule where the provider supports one, and run this where it
     * does not.
     *
     * It does not distinguish uploads this adapter started from those another
     * writer started: anything unfinished after the TTL (default a day) is treated
     * as abandoned, exactly as the lifecycle rule would.
     */
    public function purgeAbandoned(bool $dryRun = false): int
    {
        $cutoff  = $this->now() - $this->uploadTtl - self::PURGE_GRACE;
        $aborted = 0;
        $keyMarker = null;
        $idMarker  = null;

        try {
            do {
                $args = ['Bucket' => $this->bucket];
                if ($keyMarker !== null) {
                    $args['KeyMarker']      = $keyMarker;
                    $args['UploadIdMarker'] = $idMarker;
                }
                $page = $this->client->listMultipartUploads($args);

                foreach ($page['Uploads'] ?? [] as $upload) {
                    $initiated = $upload['Initiated'] ?? null;
                    $started   = $initiated instanceof \DateTimeInterface ? $initiated->getTimestamp() : null;
                    if ($started === null || $started > $cutoff) {
                        continue;
                    }
                    if ($dryRun) {
                        $aborted++;
                        continue;
                    }
                    try {
                        $this->client->abortMultipartUpload([
                            'Bucket'   => $this->bucket,
                            'Key'      => (string) $upload['Key'],
                            'UploadId' => (string) $upload['UploadId'],
                        ]);
                        $aborted++;
                    } catch (AwsException $e) {
                        if ($e->getAwsErrorCode() !== 'NoSuchUpload') {
                            throw $e;
                        }
                    }
                }

                $truncated = (bool) ($page['IsTruncated'] ?? false);
                $keyMarker = $truncated ? (string) $page['NextKeyMarker'] : null;
                $idMarker  = $truncated ? (string) $page['NextUploadIdMarker'] : null;
            } while ($truncated);
        } catch (\Throwable $e) {
            throw new \RuntimeException("Storage(S3): unable to sweep abandoned uploads: {$e->getMessage()}", previous: $e);
        }

        return $aborted;
    }

    private function sessions(): UploadSessions
    {
        return $this->sessions
            ?? throw new \RuntimeException('Storage(S3): resumable uploads need a CachePort to keep their sessions in.');
    }

    /** @return array{v: int, key: string, s3: string, total: ?int, received: int, parts: int} */
    private function session(string $uploadId): array
    {
        /** @var array{v: int, key: string, s3: string, total: ?int, received: int, parts: int} */
        return $this->sessions()->load($uploadId);
    }

    /**
     * A vendor failure as a RuntimeException. A bucket that no longer knows the
     * upload (a lifecycle rule got there first) is the SAME condition as an
     * expired session, so it is reported and cleaned up as one.
     */
    private function translate(\Throwable $e, string $action, string $uploadId): \RuntimeException
    {
        if ($e instanceof AwsException) {
            if ($e->getAwsErrorCode() === 'NoSuchUpload') {
                $this->sessions?->forget($uploadId);

                return new \RuntimeException('Storage(S3): unknown or expired upload.', previous: $e);
            }

            return new \RuntimeException("Storage(S3): unable to {$action}: {$e->getMessage()}", previous: $e);
        }

        // Our own failures (a part-count mismatch) already say what went wrong.
        return $e instanceof \RuntimeException
            ? $e
            : new \RuntimeException("Storage(S3): unable to {$action}: {$e->getMessage()}", previous: $e);
    }

    private function now(): int
    {
        return $this->clock?->timestamp() ?? time();
    }

    public function temporaryUrl(string $path, int $expiresInSeconds = 3600): string
    {
        $command = $this->client->getCommand('GetObject', [
            'Bucket' => $this->bucket,
            'Key'    => ltrim($path, '/'),
        ]);
        $request = $this->client->createPresignedRequest($command, '+' . max(1, $expiresInSeconds) . ' seconds');

        return (string) $request->getUri();
    }

    public function exists(string $path): bool
    {
        try {
            return $this->fs->fileExists($path);
        } catch (FilesystemException) {
            return false;
        }
    }

    public function delete(string $path): bool
    {
        try {
            $this->fs->delete($path);
            return true;
        } catch (FilesystemException) {
            return false;
        }
    }

    private function join(string $path, string $filename): string
    {
        $path = trim($path, '/');
        return $path === '' ? $filename : $path . '/' . $filename;
    }
}

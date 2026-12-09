<?php

declare(strict_types=1);

namespace Plugins\Storage\Infrastructure;

use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\CachePort;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\ClockPort;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\RangeReadableStorage;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\ResumableStorage;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\StoragePort;
use Plugins\Storage\Infrastructure\Upload\UploadSessions;

/**
 * Local-disk StoragePort adapter (GDA rewrite of the 0.3 Filesystem providers).
 *
 * Zero-dependency: native fopen/flock/rename only — no Flysystem, no Laravel
 * FilesystemManager. Writes are atomic (write to a temp file under the same
 * directory, then rename over the target) and guarded against path traversal so
 * a caller can never escape the configured root.
 *
 * temporaryUrl() produces an HMAC-signed, expiring URL of the form
 *   {base}/{path}?expires={ts}&signature={hmac}
 * which a download controller can verify with the same secret. When no secret is
 * configured the URL is returned unsigned (suitable for local/dev use only).
 *
 * store()/storeStream() bound their write against $maxPutBytes (0 = unlimited)
 * so an attacker-influenced upload size cannot fill the disk; get() bounds its
 * read the same way against $maxGetBytes. Directories are created 0750 (owner+
 * group only) — file-level visibility already governs read access, so a 0775
 * directory would needlessly let "other" list filenames inside it.
 *
 * RESUMABLE UPLOADS (ResumableStorage). Chunks are appended, in order, to ONE
 * part file under `<root>/.resumable/<id>.part`; completeUpload() renames it onto
 * the final path, so the object appears all at once or not at all. The session
 * (where it is going, how much has arrived) lives in the CachePort under a
 * sliding TTL, so an abandoned upload expires. The part file does NOT expire by
 * itself — nothing is watching the disk — which is what purgeAbandoned() is for;
 * see its docblock. `.resumable` is a reserved name: no public method accepts a
 * path under it, so one user cannot read or overwrite another's in-flight chunks
 * by naming them.
 */
final class LocalStorageAdapter implements StoragePort, RangeReadableStorage, ResumableStorage
{
    /** Directory (under the root) holding in-flight chunk data. Reserved. */
    public const RESUMABLE_DIR = '.resumable';

    /** Slack, in seconds, before purgeAbandoned() treats a part file as dead — see there. */
    private const PURGE_GRACE = 60;

    private readonly string $root;

    private readonly ?UploadSessions $sessions;

    /**
     * @param int $maxGetBytes 0 falls back to a 16 MiB safety cap — get() must
     *                         always bound its buffering, unlike uploads.
     * @param int $maxPutBytes 0 = unlimited (backward-compatible default). Set
     *                         to bound store()/storeStream() against filling
     *                         the disk from attacker-influenced upload sizes.
     *                         Also bounds a resumable upload's total.
     * @param ?CachePort $cache Where resumable-upload sessions live. null leaves
     *                         the ResumableStorage methods throwing — there is
     *                         nowhere to keep a session, and a per-process array
     *                         would lose it on the next request.
     * @param int $uploadTtl   Seconds an upload session survives without a chunk.
     * @param ?ClockPort $clock Time source for the part-file ages; null = the system clock.
     */
    public function __construct(
        string $root,
        private readonly string $urlBase = '',
        private readonly string $urlSecret = '',
        private readonly int $maxGetBytes = 16 * 1024 * 1024,
        private readonly int $maxPutBytes = 0,
        ?CachePort $cache = null,
        private readonly int $uploadTtl = 86400,
        private readonly ?ClockPort $clock = null,
    ) {
        $resolved = rtrim($root, '/\\');
        $this->root = $resolved === '' ? '/' : $resolved;
        $this->sessions = $cache === null ? null : new UploadSessions($cache, $uploadTtl, 'storage.upload.local');
    }

    public function store(string $contents, string $filename, string $path = '', string $visibility = 'private'): string
    {
        if ($this->maxPutBytes > 0 && strlen($contents) > $this->maxPutBytes) {
            throw new \RuntimeException(sprintf(
                'Storage: content for [%s] is %d bytes, over the %d-byte store() limit. Use storeStream().',
                $filename,
                strlen($contents),
                $this->maxPutBytes,
            ));
        }

        $relative = $this->join($path, $filename);
        $absolute = $this->absolute($relative);

        $dir = dirname($absolute);
        if (!is_dir($dir) && !mkdir($dir, 0750, true) && !is_dir($dir)) {
            throw new \RuntimeException("Storage: unable to create directory [{$dir}].");
        }

        // Atomic write: temp file in the same dir, then rename over the target.
        $temp = $dir . '/.' . bin2hex(random_bytes(8)) . '.tmp';
        $handle = fopen($temp, 'wb');
        if ($handle === false) {
            throw new \RuntimeException("Storage: unable to open temp file in [{$dir}].");
        }
        try {
            flock($handle, LOCK_EX);
            $expected = strlen($contents);
            $written  = fwrite($handle, $contents);
            // Detect short writes (e.g. disk full) before publishing the file.
            if ($written === false || $written !== $expected) {
                throw new \RuntimeException("Storage: failed to write file [{$relative}] (disk full?).");
            }
            fflush($handle);
            // Durability: flush kernel buffers to disk so the rename publishes
            // a fully-persisted file even across a crash/power loss.
            if (function_exists('fsync')) {
                @fsync($handle);
            }
            flock($handle, LOCK_UN);
        } catch (\Throwable $e) {
            fclose($handle);
            @unlink($temp);
            throw $e;
        }
        fclose($handle);

        if (!rename($temp, $absolute)) {
            @unlink($temp);
            throw new \RuntimeException("Storage: unable to persist file [{$relative}].");
        }

        $this->applyVisibility($absolute, $visibility, $relative);

        return $relative;
    }

    public function storeStream($resource, string $filename, string $path = '', string $visibility = 'private'): string
    {
        if (!is_resource($resource)) {
            throw new \InvalidArgumentException('Storage: storeStream expects a readable resource.');
        }

        $relative = $this->join($path, $filename);
        $absolute = $this->absolute($relative);

        $dir = dirname($absolute);
        if (!is_dir($dir) && !mkdir($dir, 0750, true) && !is_dir($dir)) {
            throw new \RuntimeException("Storage: unable to create directory [{$dir}].");
        }

        // Atomic write: stream-copy to a temp file in the same dir, then rename.
        $temp   = $dir . '/.' . bin2hex(random_bytes(8)) . '.tmp';
        $handle = fopen($temp, 'wb');
        if ($handle === false) {
            throw new \RuntimeException("Storage: unable to open temp file in [{$dir}].");
        }
        try {
            flock($handle, LOCK_EX);
            // Cap the copy at maxPutBytes+1: a source under the limit reaches
            // EOF before that, so $copied stays <= maxPutBytes; a source AT or
            // OVER it copies exactly maxPutBytes+1, which the check below
            // rejects. This bounds a stream of UNKNOWN length (e.g. a chunked
            // upload) without ever buffering more than one byte past the cap —
            // reject, never silently truncate.
            $copied = $this->maxPutBytes > 0
                ? stream_copy_to_stream($resource, $handle, $this->maxPutBytes + 1)
                : stream_copy_to_stream($resource, $handle);
            if ($copied === false) {
                throw new \RuntimeException("Storage: failed to stream file [{$relative}] (disk full?).");
            }
            if ($this->maxPutBytes > 0 && $copied > $this->maxPutBytes) {
                throw new \RuntimeException(sprintf(
                    'Storage: stream for [%s] is over the %d-byte storeStream() limit.',
                    $relative,
                    $this->maxPutBytes,
                ));
            }
            fflush($handle);
            if (function_exists('fsync')) {
                @fsync($handle);
            }
            flock($handle, LOCK_UN);
        } catch (\Throwable $e) {
            fclose($handle);
            @unlink($temp);
            throw $e;
        }
        fclose($handle);

        if (!rename($temp, $absolute)) {
            @unlink($temp);
            throw new \RuntimeException("Storage: unable to persist file [{$relative}].");
        }

        $this->applyVisibility($absolute, $visibility, $relative);

        return $relative;
    }

    /**
     * Read a whole object into memory.
     *
     * SMALL FILES ONLY. This buffers the entire object, so a large upload can
     * exhaust the process memory limit — and since uploads are usually
     * attacker-influenced in size, that is a denial-of-service primitive. Use
     * readStream() for anything that is not known to be small.
     *
     * The cap (STORAGE_MAX_GET_BYTES, default 16 MiB) turns that failure into a
     * clear exception instead of an OOM kill that takes the worker with it.
     */
    public function get(string $path): string
    {
        $absolute = $this->absolute($path);
        if (!is_file($absolute)) {
            throw new \RuntimeException("Storage: file [{$path}] not found.");
        }

        $size = @filesize($absolute);

        if ($size !== false && $size > $this->maxGetBytes) {
            throw new \RuntimeException(sprintf(
                'Storage: file [%s] is %d bytes, over the %d-byte get() limit. Use readStream().',
                $path,
                $size,
                $this->maxGetBytes,
            ));
        }

        $contents = file_get_contents($absolute);
        if ($contents === false) {
            throw new \RuntimeException("Storage: unable to read file [{$path}].");
        }
        return $contents;
    }

    public function readStream(string $path)
    {
        $absolute = $this->absolute($path);
        if (!is_file($absolute)) {
            throw new \RuntimeException("Storage: file [{$path}] not found.");
        }
        $handle = fopen($absolute, 'rb');
        if ($handle === false) {
            throw new \RuntimeException("Storage: unable to open file [{$path}].");
        }
        return $handle;
    }

    /**
     * A file handle seeked to $offset. It continues to EOF — the contract lets
     * the caller bound the read, so no copy of the range is made here.
     */
    public function readRange(string $path, int $offset, ?int $length = null)
    {
        if ($offset < 0) {
            throw new \InvalidArgumentException('Storage: readRange offset must not be negative.');
        }
        if ($length !== null && $length < 1) {
            throw new \InvalidArgumentException('Storage: readRange length must be at least 1.');
        }

        $handle = $this->readStream($path);
        if ($offset > 0 && fseek($handle, $offset) !== 0) {
            fclose($handle);
            throw new \RuntimeException("Storage: unable to seek to byte {$offset} of [{$path}].");
        }

        return $handle;
    }

    // ── Resumable uploads ────────────────────────────────────────────────────

    public function createUpload(string $filename, string $path = '', ?int $totalSize = null, string $visibility = 'private'): string
    {
        $sessions = $this->sessions();

        if ($totalSize !== null && $totalSize < 0) {
            throw new \InvalidArgumentException('Storage: the declared upload size must not be negative.');
        }
        if (trim($filename, '/\\') === '') {
            throw new \InvalidArgumentException('Storage: an upload needs a filename.');
        }
        if ($totalSize !== null && $this->maxPutBytes > 0 && $totalSize > $this->maxPutBytes) {
            throw new \RuntimeException(sprintf(
                'Storage: the declared upload size of %d bytes is over the %d-byte limit.',
                $totalSize,
                $this->maxPutBytes,
            ));
        }

        // Resolved NOW so a traversal or symlink escape is refused before a single
        // chunk is accepted, and again at completion (a link can appear between).
        $relative = $this->join($path, $filename);
        $this->absolute($relative);

        $id = $sessions->create([
            'v'          => 1,
            'key'        => $this->normalise($relative),
            'visibility' => $visibility === 'public' ? 'public' : 'private',
            'total'      => $totalSize,
            'received'   => 0,
        ]);

        try {
            $dir = $this->root . '/' . self::RESUMABLE_DIR;
            if (!is_dir($dir) && !mkdir($dir, 0750, true) && !is_dir($dir)) {
                throw new \RuntimeException('Storage: unable to create the resumable-upload directory.');
            }
            $handle = fopen($this->partFile($id), 'xb');
            if ($handle === false) {
                throw new \RuntimeException('Storage: unable to open a part file for the upload.');
            }
            fclose($handle);
            @chmod($this->partFile($id), 0600);
            $this->stamp($this->partFile($id));
        } catch (\Throwable $e) {
            $sessions->forget($id);
            @unlink($this->partFile($id));
            throw $e;
        }

        return $id;
    }

    public function appendChunk(string $uploadId, int $offset, string $chunk): int
    {
        $sessions = $this->sessions();

        return $sessions->exclusive($uploadId, function () use ($sessions, $uploadId, $offset, $chunk): int {
            $state = $this->liveSession($uploadId);
            $part  = $this->partFile($uploadId);

            if (!UploadSessions::admit($state, $offset, \strlen($chunk), $this->maxPutBytes)) {
                // A replay: nothing to write, but the client is clearly alive.
                $this->stamp($part);
                $sessions->save($uploadId, $state);

                return $state['received'];
            }

            // The part file, not the cache, is what a chunk is written INTO — and
            // a crash between the write and the cache update leaves the file longer
            // than the session says. Writing at `received` and truncating to the
            // new end makes that harmless: the leftover bytes are overwritten.
            $handle = @fopen($part, 'r+b');
            if ($handle === false) {
                $sessions->forget($uploadId);
                throw new \RuntimeException('Storage: unknown or expired upload.');
            }
            try {
                flock($handle, LOCK_EX);
                if (fseek($handle, $state['received']) !== 0) {
                    throw new \RuntimeException('Storage: unable to position the part file.');
                }
                $written = fwrite($handle, $chunk);
                $end     = $state['received'] + \strlen($chunk);
                if ($written !== \strlen($chunk) || !ftruncate($handle, $end)) {
                    throw new \RuntimeException('Storage: failed to write the chunk (disk full?).');
                }
                fflush($handle);
                if (function_exists('fsync')) {
                    @fsync($handle);
                }
                flock($handle, LOCK_UN);
            } finally {
                fclose($handle);
            }

            $this->stamp($part);
            $state['received'] = $end;
            $sessions->save($uploadId, $state);

            return $end;
        });
    }

    public function uploadedBytes(string $uploadId): int
    {
        $this->sessions();

        return $this->liveSession($uploadId)['received'];
    }

    public function completeUpload(string $uploadId): string
    {
        $sessions = $this->sessions();

        return $sessions->exclusive($uploadId, function () use ($sessions, $uploadId): string {
            $state = $this->liveSession($uploadId);
            $part  = $this->partFile($uploadId);

            if ($state['total'] !== null && $state['received'] !== $state['total']) {
                throw new \InvalidArgumentException(sprintf(
                    'Storage: the upload has %d of its declared %d bytes; send the rest before completing it.',
                    $state['received'],
                    $state['total'],
                ));
            }

            clearstatcache(true, $part);
            if (@filesize($part) !== $state['received']) {
                throw new \RuntimeException('Storage: the part file does not match the received byte count.');
            }

            $absolute = $this->absolute($state['key']);
            $dir      = dirname($absolute);
            if (!is_dir($dir) && !mkdir($dir, 0750, true) && !is_dir($dir)) {
                throw new \RuntimeException("Storage: unable to create directory [{$dir}].");
            }
            if (!rename($part, $absolute)) {
                throw new \RuntimeException("Storage: unable to publish [{$state['key']}].");
            }

            $this->applyVisibility($absolute, $state['visibility'], $state['key']);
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
        @unlink($this->partFile($uploadId));
        $sessions->forget($uploadId);
    }

    /**
     * Delete the chunk data of every upload that has gone quiet for longer than
     * the session TTL. Returns how many part files were removed — or, with
     * $dryRun, how many WOULD be, deleting nothing.
     *
     * THIS IS WHAT MAKES "ABANDONED UPLOADS EXPIRE" TRUE ON DISK. The cache entry
     * lapses by itself, but the part file is just a file: nothing deletes it when
     * the entry does, so without this sweep every abandoned upload leaks up to its
     * full size forever. Run it from cron (`storage:uploads:purge`).
     *
     * It is keyed on the part file's modification time, which every accepted chunk
     * (and every replay) sets from the same clock the session TTL uses, so a file
     * old enough to be purged belongs to a session that has already expired — a
     * live upload is never touched. The small grace covers a cache host whose
     * clock runs a little ahead of this one.
     *
     * It never reads the session store: the cache having lost the entry is the
     * situation being cleaned up, not a precondition.
     */
    public function purgeAbandoned(bool $dryRun = false): int
    {
        $dir = $this->root . '/' . self::RESUMABLE_DIR;
        if (!is_dir($dir)) {
            return 0;
        }

        $cutoff  = $this->now() - $this->uploadTtl - self::PURGE_GRACE;
        $removed = 0;

        foreach (glob($dir . '/*.part') ?: [] as $file) {
            clearstatcache(true, $file);
            $mtime = @filemtime($file);
            if ($mtime !== false && $mtime <= $cutoff && ($dryRun || @unlink($file))) {
                $removed++;
            }
        }

        return $removed;
    }

    private function sessions(): UploadSessions
    {
        return $this->sessions
            ?? throw new \RuntimeException('Storage: resumable uploads need a CachePort to keep their sessions in.');
    }

    /**
     * The session for an id, or an "unknown or expired" failure — which also
     * deletes the id's part file, since a session that has lapsed has no further
     * use for its bytes.
     *
     * @return array{v: int, key: string, visibility: string, total: ?int, received: int}
     */
    private function liveSession(string $uploadId): array
    {
        try {
            /** @var array{v: int, key: string, visibility: string, total: ?int, received: int} */
            return $this->sessions()->load($uploadId);
        } catch (\RuntimeException $e) {
            if (UploadSessions::isValidId($uploadId)) {
                @unlink($this->partFile($uploadId));
            }
            throw $e;
        }
    }

    /** The part file of a VALIDATED id. Never built from caller text other than that hex id. */
    private function partFile(string $uploadId): string
    {
        if (!UploadSessions::isValidId($uploadId)) {
            throw new \RuntimeException('Storage: unknown or expired upload.');
        }

        return $this->root . '/' . self::RESUMABLE_DIR . '/' . $uploadId . '.part';
    }

    /** Set a part file's mtime from the injected clock, so ages are measured on one clock. */
    private function stamp(string $file): void
    {
        @touch($file, $this->now());
    }

    private function now(): int
    {
        return $this->clock?->timestamp() ?? time();
    }

    public function temporaryUrl(string $path, int $expiresInSeconds = 3600): string
    {
        $relative = $this->normalise($path);
        $base     = rtrim($this->urlBase, '/');
        $url      = ($base === '' ? '' : $base) . '/' . ltrim($relative, '/');

        if ($this->urlSecret === '') {
            return $url;
        }

        $expires   = time() + max(1, $expiresInSeconds);
        $signature = hash_hmac('sha256', $relative . '|' . $expires, $this->urlSecret);

        return $url . '?expires=' . $expires . '&signature=' . $signature;
    }

    public function exists(string $path): bool
    {
        return is_file($this->absolute($path));
    }

    /**
     * Byte size of a stored object without reading it — lets a caller decide
     * get() vs readStream() before touching file contents, or answer `Range`.
     */
    public function size(string $path): int
    {
        $absolute = $this->absolute($path);
        $size     = @filesize($absolute);
        if ($size === false) {
            throw new \RuntimeException("Storage: file [{$path}] not found.");
        }
        return $size;
    }

    /**
     * Adapter-native extra: not part of StoragePort, so a caller depending on
     * the port alone cannot use it. Fine for code that already knows it is
     * talking to the local driver (an admin CLI, a cleanup job); a Service
     * behind the port must not narrow to this concrete class.
     */
    public function lastModified(string $path): int
    {
        $absolute = $this->absolute($path);
        $time     = @filemtime($absolute);
        if ($time === false) {
            throw new \RuntimeException("Storage: file [{$path}] not found.");
        }
        return $time;
    }

    /** @see lastModified() — same adapter-native-extra caveat applies. */
    public function mimeType(string $path): string
    {
        $absolute = $this->absolute($path);
        if (!is_file($absolute)) {
            throw new \RuntimeException("Storage: file [{$path}] not found.");
        }

        $finfo = finfo_open(FILEINFO_MIME_TYPE);
        if ($finfo === false) {
            throw new \RuntimeException('Storage: unable to initialise fileinfo.');
        }
        try {
            $mime = finfo_file($finfo, $absolute);
        } finally {
            finfo_close($finfo);
        }
        if ($mime === false) {
            throw new \RuntimeException("Storage: unable to determine mime type of [{$path}].");
        }
        return $mime;
    }

    public function delete(string $path): bool
    {
        $absolute = $this->absolute($path);
        return !is_file($absolute) || unlink($absolute);
    }

    /**
     * Verify a signature previously produced by temporaryUrl(). Useful for a
     * download controller. Uses hash_equals to avoid timing leaks.
     */
    public function verifyTemporaryUrl(string $path, int $expires, string $signature): bool
    {
        if ($this->urlSecret === '' || $expires < time()) {
            return false;
        }
        $expected = hash_hmac('sha256', $this->normalise($path) . '|' . $expires, $this->urlSecret);
        return hash_equals($expected, $signature);
    }

    // ── Path safety ──────────────────────────────────────────────────────────

    private function join(string $path, string $filename): string
    {
        $path = trim($path, '/');
        return $path === '' ? $filename : $path . '/' . $filename;
    }

    /** Resolve a caller path to an absolute path inside the root, or throw. */
    private function absolute(string $path): string
    {
        $absolute = $this->root . '/' . $this->normalise($path);

        // normalise() rejects ".." textually, which does NOT stop a SYMLINK
        // inside the root pointing out of it: "uploads/link/secret" contains no
        // traversal segment, yet resolves wherever the link points. Canonicalise
        // and re-check.
        //
        // realpath() returns false for a path that does not exist yet — the
        // normal case when writing — so in that case canonicalise the deepest
        // EXISTING ancestor instead, which is what a symlink would live in.
        $resolved = realpath($absolute);
        if ($resolved === false) {
            $resolved = $this->resolveExistingAncestor($absolute);
        }

        if ($resolved !== null && !$this->isInsideRoot($resolved)) {
            throw new \RuntimeException('Storage: path escapes the storage root.');
        }

        return $absolute;
    }

    /** The canonical path of the deepest existing ancestor of $absolute, or null. */
    private function resolveExistingAncestor(string $absolute): ?string
    {
        $dir = \dirname($absolute);

        while ($dir !== '' && $dir !== '/' && $dir !== '.') {
            $real = realpath($dir);
            if ($real !== false) {
                return $real;
            }
            $parent = \dirname($dir);
            if ($parent === $dir) {
                break;
            }
            $dir = $parent;
        }

        return null;
    }

    /** Canonical containment check, comparing WITH a trailing separator. */
    private function isInsideRoot(string $resolved): bool
    {
        $root = realpath($this->root);
        if ($root === false) {
            return true; // root not created yet — nothing to escape from
        }

        // Trailing separator so "/data/storage-evil" is not read as a child of
        // "/data/storage".
        return $resolved === $root || str_starts_with($resolved, rtrim($root, '/') . '/');
    }

    /**
     * Apply the requested visibility, FAILING if it could not be applied.
     *
     * chmod()'s return used to be discarded, so when it failed — a different
     * owner, a filesystem without POSIX permissions, a restrictive umask on a
     * mounted volume — the file stayed 0644 and the caller was told the private
     * write had succeeded. A file believed private and actually world-readable
     * is worse than a failed write.
     */
    private function applyVisibility(string $absolute, string $visibility, string $relative): void
    {
        $mode = $visibility === 'public' ? 0644 : 0600;

        if (@chmod($absolute, $mode)) {
            return;
        }

        // Verify before failing: some filesystems report false yet already have
        // the right mode, and others cannot represent permissions at all.
        $actual = @fileperms($absolute);
        if ($actual !== false && ($actual & 0777) === $mode) {
            return;
        }

        @unlink($absolute); // do not leave a file that is more permissive than requested

        throw new \RuntimeException(sprintf(
            'Storage: could not set %s permissions on [%s]. The file was removed rather than '
            . 'left readable by others.',
            $visibility,
            $relative,
        ));
    }

    /** Reject traversal and normalise to a clean relative path. */
    private function normalise(string $path): string
    {
        $path = str_replace('\\', '/', $path);
        $segments = [];
        foreach (explode('/', $path) as $segment) {
            if ($segment === '' || $segment === '.') {
                continue;
            }
            if ($segment === '..') {
                throw new \RuntimeException('Storage: path traversal is not allowed.');
            }
            $segments[] = $segment;
        }

        // The resumable-upload directory is internal. Reserved case-insensitively:
        // on a case-insensitive filesystem ".Resumable" is the same directory.
        if ($segments !== [] && strtolower($segments[0]) === self::RESUMABLE_DIR) {
            throw new \RuntimeException('Storage: the [' . self::RESUMABLE_DIR . '] directory is reserved.');
        }

        return implode('/', $segments);
    }
}

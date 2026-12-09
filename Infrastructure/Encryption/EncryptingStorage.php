<?php

declare(strict_types=1);

namespace Plugins\Storage\Infrastructure\Encryption;

use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\EncryptionPort;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\StoragePort;

/**
 * A StoragePort that encrypts everything it stores, in front of another one.
 *
 * ONE DECORATOR PER BUCKET. "Per-bucket" encryption is composition: the plugin
 * wraps the one bucket (or local root) it is configured for when
 * STORAGE_ENCRYPT is on, and a project with several buckets wraps whichever of
 * them it wants — `new EncryptingStorage($inner, $port, 'v1')` — and leaves the
 * rest alone. Each decorator is independent.
 *
 * WHAT THE BYTES LOOK LIKE: see {@see Envelope}. The inner adapter only ever
 * sees ciphertext, which is why the three things below behave as they do.
 *
 * VISIBILITY IS IGNORED. Everything is stored private. A "public" object would
 * be served by the bucket as ciphertext, which no client can read, so the option
 * could only produce a broken file.
 *
 * temporaryUrl() REFUSES. Same reason: a pre-signed URL hands out the object's
 * stored bytes. Serve an encrypted object by reading it through this class and
 * streaming the plaintext from the application.
 *
 * NO RANGE READS. This does not implement RangeReadableStorage: the plaintext
 * size is not known without walking every frame, and a byte offset into the
 * plaintext is not an offset into the ciphertext. A consumer falls back to
 * readStream(), as the capability's own contract requires.
 *
 * LEGACY PLAINTEXT. An object with no envelope is refused on read unless
 * $allowPlaintextReads is set. Serving it "because it is not encrypted" would let
 * anyone who can write to the bucket (but holds no key) replace an object with
 * content of their choosing, and have it served as genuine. Turn the allowance on
 * only while moving an existing bucket across, and off again once `storage:rekey`
 * has encrypted everything.
 *
 * SIZE LIMITS apply to PLAINTEXT here. Construct the inner adapter with no
 * put-limit of its own: ciphertext is about 1.8x larger, so an inner limit set to
 * the plaintext ceiling would reject objects the caller is allowed to store.
 */
class EncryptingStorage implements StoragePort
{
    private const TEMP_MEMORY_BYTES = 2 * 1024 * 1024;

    protected readonly Envelope $envelope;

    public function __construct(
        protected readonly StoragePort $inner,
        EncryptionPort $port,
        string $keyVersion,
        private readonly int $maxGetBytes = 16 * 1024 * 1024,
        protected readonly int $maxPutBytes = 0,
        private readonly bool $allowPlaintextReads = false,
    ) {
        $this->envelope = new Envelope($port, $keyVersion);
    }

    public function keyVersion(): string
    {
        return $this->envelope->keyVersion();
    }

    // ── Writing ──────────────────────────────────────────────────────────────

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

        $header = $this->envelope->newHeader();
        $out    = $header->raw;
        $length = strlen($contents);
        $index  = 0;
        $offset = 0;
        do {
            $slice  = substr($contents, $offset, Envelope::FRAME_BYTES);
            $offset += strlen($slice);
            $out   .= $this->envelope->seal($header, $index++, $slice, $offset >= $length);
        } while ($offset < $length);

        return $this->inner->store($out, $filename, $path, 'private');
    }

    public function storeStream($resource, string $filename, string $path = '', string $visibility = 'private'): string
    {
        if (!is_resource($resource)) {
            throw new \InvalidArgumentException('Storage: storeStream expects a readable resource.');
        }

        [$cipher] = $this->sealStream($resource, $this->envelope->newHeader(), $this->maxPutBytes, $filename);
        try {
            return $this->inner->storeStream($cipher, $filename, $path, 'private');
        } finally {
            fclose($cipher);
        }
    }

    // ── Reading ──────────────────────────────────────────────────────────────

    public function get(string $path): string
    {
        $limit  = $this->maxGetBytes > 0 ? $this->maxGetBytes : 16 * 1024 * 1024;
        $stream = $this->readStream($path);
        try {
            $contents = stream_get_contents($stream, $limit + 1);
        } finally {
            fclose($stream);
        }

        if ($contents === false) {
            throw new \RuntimeException("Storage: unable to read file [{$path}].");
        }
        if (strlen($contents) > $limit) {
            throw new \RuntimeException(sprintf(
                'Storage: file [%s] is over the %d-byte get() limit. Use readStream().',
                $path,
                $limit,
            ));
        }

        return $contents;
    }

    public function readStream(string $path)
    {
        $in     = $this->inner->readStream($path);
        $header = null;
        try {
            $header = Envelope::readHeader($in);
        } catch (EnvelopeException $e) {
            fclose($in);
            throw new EnvelopeException($e->getMessage() . " [{$path}]");
        }

        if ($header === null) {
            fclose($in);
            if (!$this->allowPlaintextReads) {
                throw new EnvelopeException(
                    "Storage: [{$path}] is not encrypted, and this bucket only serves encrypted objects "
                    . '(STORAGE_ENCRYPT_PLAINTEXT_READS=false).',
                );
            }

            return $this->inner->readStream($path); // legacy object, served as stored
        }

        return DecryptingStream::open(new FrameReader($this->envelope, $header, $in), $in);
    }

    public function temporaryUrl(string $path, int $expiresInSeconds = 3600): string
    {
        throw new \RuntimeException(
            'Storage: an encrypted bucket cannot hand out direct URLs — they would serve ciphertext. '
            . 'Read the object through the application and stream the plaintext.',
        );
    }

    public function exists(string $path): bool
    {
        return $this->inner->exists($path);
    }

    public function delete(string $path): bool
    {
        return $this->inner->delete($path);
    }

    // ── Key rotation ─────────────────────────────────────────────────────────

    /**
     * What an object is, from its header alone — a few dozen bytes, never the
     * body. Reads the RAW stored bytes, so it sees the version an object was
     * written under; read() through this class would hide it.
     *
     * @throws EnvelopeException when the object starts like an envelope but is damaged
     */
    public function inspect(string $path): ObjectState
    {
        $in = $this->inner->readStream($path);
        try {
            $header = Envelope::readHeader($in);
        } finally {
            fclose($in);
        }

        return match (true) {
            $header === null                                       => ObjectState::Plaintext,
            $header->keyVersion === $this->envelope->keyVersion() => ObjectState::Current,
            default                                                => ObjectState::Stale,
        };
    }

    /**
     * Re-encrypt one object under the current key version.
     *
     * Decrypts with whatever the port can (so the previous key must still be
     * configured), re-encrypts into a temporary stream, then DECRYPTS THAT AGAIN
     * and compares a SHA-256 of the plaintext with the original's. Only after the
     * copy has proved it decrypts to the same bytes is anything written. A
     * failure anywhere before that point leaves the stored object untouched — which
     * also covers a value whose key is gone, so nothing is ever "re-encrypted" from
     * garbage.
     *
     * Just before the write the object's header nonce is read again; if it is not
     * the one that was decrypted, somebody rewrote the object meanwhile and this
     * copy would silently undo their write, so it is skipped (RewriteOutcome::Changed)
     * for the next run. The window between that check and the write is not zero —
     * run rekey while the keys it touches are quiescent where that matters.
     *
     * A legacy plaintext object is encrypted the same way; its stored visibility
     * becomes private.
     *
     * @param bool $commit false = decrypt and re-encrypt end to end but write nothing
     * @throws EnvelopeException when the object cannot be decrypted
     */
    public function rewrite(string $path, bool $commit): RewriteOutcome
    {
        $source = $this->inner->readStream($path);
        $hash   = hash_init('sha256');
        $nonce  = null;
        try {
            $old = Envelope::readHeader($source);
            $nonce = $old?->nonce;

            if ($old === null) {
                fclose($source);
                $source = $this->inner->readStream($path); // plaintext: read it again from byte 0
                [$cipher, $plainBytes] = $this->sealStream($source, $this->envelope->newHeader(), 0, $path, $hash);
            } else {
                [$cipher, $plainBytes] = $this->resealFrames(new FrameReader($this->envelope, $old, $source), $hash);
            }
        } finally {
            if (\is_resource($source)) {
                fclose($source);
            }
        }

        try {
            // Prove the copy before it can replace anything.
            rewind($cipher);
            $check = hash_init('sha256');
            $seen  = $this->drain($cipher, $check);
            if ($seen !== $plainBytes || !hash_equals(hash_final($hash), hash_final($check))) {
                throw new EnvelopeException("Storage: the re-encrypted copy of [{$path}] did not match the original; nothing was written.");
            }

            if (!$commit) {
                return RewriteOutcome::Verified;
            }

            if (!$this->unchangedSince($path, $nonce)) {
                return RewriteOutcome::Changed;
            }

            rewind($cipher);
            $slash = strrpos($path, '/');
            $dir   = $slash === false ? '' : substr($path, 0, $slash);
            $name  = $slash === false ? $path : substr($path, $slash + 1);
            $this->inner->storeStream($cipher, $name, $dir, 'private');

            return RewriteOutcome::Rewritten;
        } finally {
            fclose($cipher);
        }
    }

    // ── Internals ────────────────────────────────────────────────────────────

    /**
     * Encrypt a plaintext stream into a temporary one.
     *
     * @param resource $in
     * @param int $maxPlain 0 = no ceiling
     * @param ?\HashContext $hash updated with every plaintext byte when given
     * @return array{0: resource, 1: int} [ciphertext stream (rewound), plaintext bytes]
     */
    protected function sealStream($in, EnvelopeHeader $header, int $maxPlain, string $label, ?\HashContext $hash = null): array
    {
        $out = fopen('php://temp/maxmemory:' . self::TEMP_MEMORY_BYTES, 'w+b');
        if ($out === false) {
            throw new \RuntimeException('Storage: unable to open a temporary stream.');
        }

        try {
            fwrite($out, $header->raw);

            $total   = 0;
            $index   = 0;
            $current = Envelope::readExact($in, Envelope::FRAME_BYTES);
            while (true) {
                $next   = Envelope::readExact($in, Envelope::FRAME_BYTES);
                $final  = $next === '';
                $total += strlen($current);
                if ($maxPlain > 0 && $total > $maxPlain) {
                    throw new \RuntimeException(sprintf(
                        'Storage: stream for [%s] is over the %d-byte storeStream() limit.',
                        $label,
                        $maxPlain,
                    ));
                }
                $hash !== null && hash_update($hash, $current);
                fwrite($out, $this->envelope->seal($header, $index++, $current, $final));
                if ($final) {
                    break;
                }
                $current = $next;
            }
        } catch (\Throwable $e) {
            fclose($out);
            throw $e;
        }

        rewind($out);

        return [$out, $total];
    }

    /**
     * Re-encrypt an already-enveloped object frame by frame, keeping its frame
     * boundaries, under a fresh header at the current key version.
     *
     * @return array{0: resource, 1: int}
     */
    private function resealFrames(FrameReader $reader, \HashContext $hash): array
    {
        $out = fopen('php://temp/maxmemory:' . self::TEMP_MEMORY_BYTES, 'w+b');
        if ($out === false) {
            throw new \RuntimeException('Storage: unable to open a temporary stream.');
        }

        try {
            $header = $this->envelope->newHeader();
            fwrite($out, $header->raw);

            $total = 0;
            $index = 0;
            while (($data = $reader->next()) !== null) {
                $total += strlen($data);
                hash_update($hash, $data);
                fwrite($out, $this->envelope->seal($header, $index++, $data, $reader->finished()));
            }
        } catch (\Throwable $e) {
            fclose($out);
            throw $e;
        }

        rewind($out);

        return [$out, $total];
    }

    /**
     * Decrypt a ciphertext stream (header included) into a hash.
     *
     * @param resource $cipher
     * @return int plaintext bytes
     */
    private function drain($cipher, \HashContext $hash): int
    {
        $header = Envelope::readHeader($cipher)
            ?? throw new EnvelopeException('Storage: the re-encrypted copy has no header.');
        $reader = new FrameReader($this->envelope, $header, $cipher);

        $total = 0;
        while (($data = $reader->next()) !== null) {
            $total += strlen($data);
            hash_update($hash, $data);
        }

        return $total;
    }

    /** Is the stored object still the one whose header nonce is $nonce (null = still plaintext)? */
    private function unchangedSince(string $path, ?string $nonce): bool
    {
        $in = $this->inner->readStream($path);
        try {
            $now = Envelope::readHeader($in);
        } catch (EnvelopeException) {
            return false;
        } finally {
            fclose($in);
        }

        return $nonce === null ? $now === null : ($now !== null && hash_equals($nonce, $now->nonce));
    }
}

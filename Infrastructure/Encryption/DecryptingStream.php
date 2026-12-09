<?php

declare(strict_types=1);

namespace Plugins\Storage\Infrastructure\Encryption;

/**
 * A read-only PHP stream wrapper that decrypts an object as it is read.
 *
 * StoragePort::readStream() must hand back a RESOURCE, and the contract exists so
 * large objects are never held in memory. Decrypting into php://temp would honour
 * the first and spill PLAINTEXT to the temp directory, which is the thing at-rest
 * encryption is meant to prevent; a wrapper decrypts frame by frame and keeps at
 * most one frame in memory.
 *
 * It is registered once, process-wide, under a private scheme. The reader and the
 * underlying stream arrive through the stream CONTEXT, never through the URL —
 * nothing a caller can type reaches it.
 *
 * A failure (tampering, truncation) THROWS out of fread(). Returning false would
 * look like end-of-file to most callers and serve a truncated object as if it
 * were whole; an exception cannot be mistaken for that.
 */
final class DecryptingStream
{
    public const SCHEME = 'hkm-storage-dec';

    /** @var resource|null set by PHP */
    public $context;

    private ?FrameReader $reader = null;

    /** @var resource|null */
    private $source = null;

    private string $buffer = '';

    public static function register(): void
    {
        if (!in_array(self::SCHEME, stream_get_wrappers(), true)) {
            stream_wrapper_register(self::SCHEME, self::class);
        }
    }

    /**
     * Wrap a positioned ciphertext stream. The returned resource owns $source and
     * closes it when closed.
     *
     * @param resource $source positioned just after the header
     * @return resource
     */
    public static function open(FrameReader $reader, $source)
    {
        self::register();

        $context = stream_context_create([self::SCHEME => ['reader' => $reader, 'source' => $source]]);
        $handle  = fopen(self::SCHEME . '://object', 'rb', false, $context);
        if ($handle === false) {
            throw new EnvelopeException('Storage: unable to open the decrypting stream.');
        }

        return $handle;
    }

    public function stream_open(string $path, string $mode, int $options, ?string &$opened_path): bool
    {
        $given = \is_resource($this->context) ? (stream_context_get_options($this->context)[self::SCHEME] ?? null) : null;
        if (!\is_array($given) || !($given['reader'] ?? null) instanceof FrameReader || !\is_resource($given['source'] ?? null)) {
            return false;
        }
        $this->reader = $given['reader'];
        $this->source = $given['source'];

        return true;
    }

    public function stream_read(int $count): string|false
    {
        while ($this->buffer === '' && $this->reader !== null && !$this->reader->finished()) {
            $this->buffer = $this->reader->next() ?? '';
        }

        $out          = substr($this->buffer, 0, $count);
        $this->buffer = (string) substr($this->buffer, $count);

        return $out;
    }

    public function stream_eof(): bool
    {
        return $this->buffer === '' && ($this->reader === null || $this->reader->finished());
    }

    public function stream_stat(): array|false
    {
        return false;
    }

    public function stream_close(): void
    {
        if (\is_resource($this->source)) {
            fclose($this->source);
        }
        $this->source = null;
        $this->reader = null;
        $this->buffer = '';
    }
}

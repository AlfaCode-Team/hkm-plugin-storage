<?php

declare(strict_types=1);

namespace Plugins\Storage\Infrastructure\Encryption;

use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\EncryptionPort;

/**
 * The on-disk format of an encrypted object, and the only code that builds or
 * parses it.
 *
 *   object  = header frame*
 *   header  = "HKMENC" 0x01 | nonce(16) | len(1) | keyVersion(len)
 *   frame   = len(4, big-endian) | payload(len)
 *   payload = EncryptionPort::encryptString( index(8) | final(1) | headerDigest(16) | data )
 *
 * WHY FRAMES. The port encrypts a STRING and returns one; there is no streaming
 * form. Encrypting a 2 GB object in one call would hold it (and its ciphertext)
 * in memory, so it is cut into frames and each is encrypted on its own. Memory is
 * bounded by one frame, not by the object.
 *
 * WHAT THE FRAME FIELDS ARE FOR. Cutting an object up opens attacks the port
 * cannot see, because it authenticates each frame in isolation: an attacker who
 * cannot forge a frame can still DROP the tail, REORDER frames, or splice frames
 * from another object. So the authenticated plaintext of each frame carries its
 * index (reorder, duplicate), a final flag (truncation — an object that ends
 * without a final frame is refused, never read as shorter), and the header digest
 * (splice, and a tampered key-version label).
 *
 * COST. The port returns base64(JSON(base64 ...)), so ciphertext is about 1.8x
 * the plaintext. That is the price of using the shared EncryptionPort rather than
 * private cryptography; it makes this suitable for documents and sensitive files,
 * and a poor fit for bulk media.
 *
 * THE KEY VERSION IS A LABEL, NOT A KEY. The port owns the key; it exposes no way
 * to ask which one produced a payload. The label is what the OPERATOR says the
 * port's current key is called (STORAGE_ENCRYPT_KEY_VERSION). Rotating the key
 * means also changing the label, which is what lets `storage:rekey` find the
 * objects still written under the old one. Nothing verifies the two agree.
 */
final class Envelope
{
    public const MAGIC = "HKMENC\x01";

    public const NONCE_BYTES = 16;

    /** Plaintext bytes per frame when this class chooses (store / storeStream). */
    public const FRAME_BYTES = 1_048_576;

    /** Largest plaintext frame a reader will accept — bounds what a hostile length prefix can make it allocate. */
    public const MAX_FRAME_BYTES = 67_108_864;

    /** magic + nonce + length byte + the longest label. */
    public const MAX_HEADER_BYTES = 7 + self::NONCE_BYTES + 1 + 32;

    private const VERSION_PATTERN = '/\A[A-Za-z0-9._-]{1,32}\z/';

    public function __construct(
        private readonly EncryptionPort $port,
        private readonly string $keyVersion,
    ) {
        if (!self::isValidVersion($keyVersion)) {
            throw new \InvalidArgumentException(
                'Storage: the encryption key version must be 1-32 characters from A-Z a-z 0-9 . _ -.',
            );
        }
    }

    public static function isValidVersion(string $version): bool
    {
        return preg_match(self::VERSION_PATTERN, $version) === 1;
    }

    public function keyVersion(): string
    {
        return $this->keyVersion;
    }

    public function newHeader(): EnvelopeHeader
    {
        $nonce = random_bytes(self::NONCE_BYTES);
        $raw   = self::MAGIC . $nonce . chr(strlen($this->keyVersion)) . $this->keyVersion;

        return new EnvelopeHeader($raw, $nonce, $this->keyVersion);
    }

    /**
     * Read a header from the start of a stream.
     *
     * Returns null when the stream does not begin with the magic — a plaintext
     * object. A stream that DOES begin with it but is cut short or carries an
     * unusable label is an error, never "plaintext": that would let a truncated
     * envelope be served as a file.
     *
     * Consumes exactly the header bytes when one is present (and only the first
     * seven when it is not), so the stream is positioned at the first frame.
     *
     * @param resource $stream
     * @throws EnvelopeException
     */
    public static function readHeader($stream): ?EnvelopeHeader
    {
        $magic = self::readExact($stream, strlen(self::MAGIC));
        if ($magic !== self::MAGIC) {
            return null;
        }

        $nonce  = self::readExact($stream, self::NONCE_BYTES);
        $length = self::readExact($stream, 1);
        if (strlen($nonce) !== self::NONCE_BYTES || $length === '') {
            throw new EnvelopeException('Storage: the encrypted object has a truncated header.');
        }

        $size = ord($length);
        // REDUNDANT BY DESIGN, and the revert check says so: isValidVersion() below
        // rejects every length this does (an empty or >32-char label cannot match its
        // pattern), so no test can tell the two apart. It stays because it bounds the
        // read BEFORE it happens, rather than after reading up to 255 hostile bytes.
        if ($size < 1 || $size > 32) {
            throw new EnvelopeException('Storage: the encrypted object has an invalid header.');
        }
        $version = self::readExact($stream, $size);
        if (strlen($version) !== $size || !self::isValidVersion($version)) {
            throw new EnvelopeException('Storage: the encrypted object has an invalid header.');
        }

        return new EnvelopeHeader(self::MAGIC . $nonce . $length . $version, $nonce, $version);
    }

    /** Encrypt one frame and return it as it is written: length prefix + payload. */
    public function seal(EnvelopeHeader $header, int $index, string $data, bool $final): string
    {
        if (strlen($data) > self::MAX_FRAME_BYTES) {
            throw new \InvalidArgumentException('Storage: a frame may hold at most ' . self::MAX_FRAME_BYTES . ' bytes.');
        }

        $payload = $this->port->encryptString(pack('J', $index) . ($final ? "\x01" : "\x00") . $header->digest . $data);

        return pack('N', strlen($payload)) . $payload;
    }

    /**
     * Decrypt and authenticate one frame's payload.
     *
     * @return array{0: string, 1: bool} [data, isFinal]
     * @throws EnvelopeException on a wrong key, tampering, a wrong index or a foreign header
     */
    public function open(EnvelopeHeader $header, int $expectedIndex, string $payload): array
    {
        try {
            $plain = $this->port->decryptString($payload);
        } catch (\Throwable $e) {
            // The class only. A port's own message could say more than a log should hold.
            throw new EnvelopeException(sprintf(
                'Storage: an encrypted frame could not be decrypted (%s) — wrong key, tampered or corrupt.',
                $e::class,
            ));
        }

        if (strlen($plain) < 25) {
            throw new EnvelopeException('Storage: an encrypted frame is malformed.');
        }

        /** @var array{1: int} $index */
        $index = unpack('J', substr($plain, 0, 8));
        $flag  = $plain[8];
        $bound = substr($plain, 9, 16);

        if (!hash_equals($header->digest, $bound)) {
            throw new EnvelopeException('Storage: an encrypted frame does not belong to this object\'s header.');
        }
        if ($index[1] !== $expectedIndex) {
            throw new EnvelopeException('Storage: encrypted frames are out of order or missing.');
        }
        if ($flag !== "\x00" && $flag !== "\x01") {
            throw new EnvelopeException('Storage: an encrypted frame is malformed.');
        }

        return [substr($plain, 25), $flag === "\x01"];
    }

    /** Longest payload a frame of MAX_FRAME_BYTES can produce, with slack for the port's own envelope. */
    public static function maxPayloadBytes(): int
    {
        return self::MAX_FRAME_BYTES * 2 + 65_536;
    }

    /**
     * Read exactly $length bytes, or fewer only at end of stream. A single
     * fread() on a network stream may return less than asked without being at
     * the end, which would otherwise read as a truncated object.
     *
     * @param resource $stream
     */
    public static function readExact($stream, int $length): string
    {
        $buffer = '';
        $empty  = 0;
        while (strlen($buffer) < $length) {
            $part = fread($stream, $length - strlen($buffer));
            if ($part === false || ($part === '' && (feof($stream) || ++$empty > 1000))) {
                break;
            }
            $buffer .= $part;
        }

        return $buffer;
    }
}

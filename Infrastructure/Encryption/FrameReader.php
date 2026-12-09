<?php

declare(strict_types=1);

namespace Plugins\Storage\Infrastructure\Encryption;

/**
 * Walks the frames of one encrypted object, in order, authenticating each.
 *
 * The invariant it enforces is the one that makes truncation detectable: an
 * object is complete only when a frame flagged final has been read AND nothing
 * follows it. Running out of bytes before that is an error, not an end of file.
 */
final class FrameReader
{
    private int $index = 0;

    private bool $finished = false;

    /** @param resource $stream positioned at the first frame (just after the header) */
    public function __construct(
        private readonly Envelope $envelope,
        private readonly EnvelopeHeader $header,
        private $stream,
    ) {}

    public function header(): EnvelopeHeader
    {
        return $this->header;
    }

    /** True once the final frame has been returned. */
    public function finished(): bool
    {
        return $this->finished;
    }

    /**
     * The next frame's plaintext (possibly '' — the final frame of an object
     * whose length is a multiple of the frame size is empty), or null once the
     * object has been fully read.
     *
     * @throws EnvelopeException
     */
    public function next(): ?string
    {
        if ($this->finished) {
            return null;
        }

        $prefix = Envelope::readExact($this->stream, 4);
        if (strlen($prefix) !== 4) {
            throw new EnvelopeException('Storage: the encrypted object ends before its final frame (truncated).');
        }

        /** @var array{1: int} $length */
        $length = unpack('N', $prefix);
        if ($length[1] < 1 || $length[1] > Envelope::maxPayloadBytes()) {
            throw new EnvelopeException('Storage: the encrypted object has an invalid frame length.');
        }

        $payload = Envelope::readExact($this->stream, $length[1]);
        if (strlen($payload) !== $length[1]) {
            throw new EnvelopeException('Storage: the encrypted object ends inside a frame (truncated).');
        }

        [$data, $final] = $this->envelope->open($this->header, $this->index, $payload);
        $this->index++;

        if ($final) {
            // Nothing may follow the final frame: appended bytes are an attack,
            // not padding.
            if (Envelope::readExact($this->stream, 1) !== '') {
                throw new EnvelopeException('Storage: the encrypted object has data after its final frame.');
            }
            $this->finished = true;
        }

        return $data;
    }
}

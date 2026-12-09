<?php

declare(strict_types=1);

namespace Plugins\Storage\Infrastructure\Encryption;

/**
 * The plaintext header of an encrypted object: magic, a random per-write nonce,
 * and the key-version label the object was written under.
 *
 * The header itself is not encrypted — it must be readable to know HOW to read
 * the rest — so it is instead BOUND to every frame: {@see Envelope::seal()} puts
 * its digest inside each frame's authenticated plaintext. Swapping a header from
 * another object, or editing the version label, then fails authentication
 * rather than being believed.
 */
final readonly class EnvelopeHeader
{
    /** First 16 bytes of SHA-256(raw header). */
    public string $digest;

    public function __construct(
        public string $raw,
        public string $nonce,
        public string $keyVersion,
    ) {
        $this->digest = substr(hash('sha256', $raw, true), 0, 16);
    }
}

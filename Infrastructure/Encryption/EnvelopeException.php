<?php

declare(strict_types=1);

namespace Plugins\Storage\Infrastructure\Encryption;

/**
 * An encrypted object could not be read: wrong key, tampered, truncated,
 * reordered, or not an envelope at all.
 *
 * The message NEVER carries key material, ciphertext, or the underlying
 * exception's text — only a fixed description and, at most, the object path. A
 * third-party EncryptionPort is free to say more in its own messages, and this is
 * the one place that decides whether that reaches a log.
 */
final class EnvelopeException extends \RuntimeException {}

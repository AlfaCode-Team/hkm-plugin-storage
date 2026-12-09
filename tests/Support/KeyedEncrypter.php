<?php

declare(strict_types=1);

namespace Tests\Unit\Plugins\Storage\Support;

use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\EncryptionPort;

/**
 * A REAL authenticated encrypter (AES-256-GCM) holding an ordered key list, so a
 * test can model rotation honestly: `[$new, $old]` encrypts with the first and
 * decrypts with either; `[$new]` alone is "the old key has been retired".
 *
 * The ground's FakeEncrypter only base64-encodes, which cannot tell a rotated key
 * from a wrong one — useless for the one property this suite exists to pin.
 */
final class KeyedEncrypter implements EncryptionPort
{
    /** @param list<string> $keys 32-byte raw keys, current first */
    public function __construct(private readonly array $keys)
    {
        foreach ($keys as $key) {
            if (strlen($key) !== 32) {
                throw new \InvalidArgumentException('keys must be 32 bytes');
            }
        }
    }

    public static function key(string $seed): string
    {
        return hash('sha256', 'test-key:' . $seed, true);
    }

    public function encrypt(mixed $value, bool $serialize = true): string
    {
        $plain = $serialize ? serialize($value) : (string) $value;
        $iv    = random_bytes(12);
        $tag   = '';
        $ct    = openssl_encrypt($plain, 'aes-256-gcm', $this->keys[0], OPENSSL_RAW_DATA, $iv, $tag);
        if ($ct === false) {
            throw new \RuntimeException('encrypt failed');
        }

        return base64_encode($iv . $tag . $ct);
    }

    public function decrypt(string $payload, bool $unserialize = true): mixed
    {
        $raw = base64_decode($payload, true);
        if ($raw === false || strlen($raw) < 28) {
            throw new \RuntimeException('malformed');
        }
        $iv  = substr($raw, 0, 12);
        $tag = substr($raw, 12, 16);
        $ct  = substr($raw, 28);

        foreach ($this->keys as $key) {
            $plain = openssl_decrypt($ct, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
            if ($plain !== false) {
                return $unserialize ? unserialize($plain, ['allowed_classes' => false]) : $plain;
            }
        }

        throw new \RuntimeException('cannot decrypt');
    }

    public function encryptString(string $value): string
    {
        return $this->encrypt($value, false);
    }

    public function decryptString(string $payload): string
    {
        return (string) $this->decrypt($payload, false);
    }
}

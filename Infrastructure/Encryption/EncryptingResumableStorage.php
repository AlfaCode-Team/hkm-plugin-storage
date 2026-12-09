<?php

declare(strict_types=1);

namespace Plugins\Storage\Infrastructure\Encryption;

use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\EncryptionPort;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\ResumableStorage;
use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\StoragePort;
use Plugins\Storage\Infrastructure\Upload\UploadSessions;

/**
 * An {@see EncryptingStorage} over an inner adapter that is itself resumable.
 *
 * It is a separate class so that `instanceof ResumableStorage` stays truthful:
 * wrapping an inner port that cannot resume yields a plain EncryptingStorage,
 * which does not claim to.
 *
 * NO PLAINTEXT IS EVER STAGED. Each chunk is encrypted as its own frame the
 * moment it arrives and only the ciphertext is appended to the inner upload. The
 * alternative — assemble plaintext, then encrypt at completion — would leave the
 * whole object unencrypted at rest for as long as an upload sat unfinished.
 * The header goes out with the first chunk, and completion appends the final
 * (empty) frame that marks the object complete.
 *
 * OFFSETS ARE PLAINTEXT OFFSETS. The caller sees byte positions in the file it is
 * uploading; this class keeps its own count (and the ciphertext position it maps
 * to) in a session of its own. The inner upload is opened with NO declared size,
 * since the ciphertext length is not known up front.
 *
 * On an S3 inner, chunks become multipart parts of CIPHERTEXT and the 5 MiB
 * minimum applies to that: send chunks of at least 4 MiB so the encrypted frame
 * clears it.
 */
final class EncryptingResumableStorage extends EncryptingStorage implements ResumableStorage
{
    private readonly UploadSessions $sessions;

    /**
     * @param StoragePort&ResumableStorage $inner
     */
    public function __construct(
        StoragePort&ResumableStorage $inner,
        EncryptionPort $port,
        string $keyVersion,
        \AlfacodeTeam\PhpServicePlatform\Kernel\Ports\CachePort $cache,
        int $uploadTtl = 86400,
        int $maxGetBytes = 16 * 1024 * 1024,
        int $maxPutBytes = 0,
        bool $allowPlaintextReads = false,
    ) {
        parent::__construct($inner, $port, $keyVersion, $maxGetBytes, $maxPutBytes, $allowPlaintextReads);
        $this->sessions = new UploadSessions($cache, $uploadTtl, 'storage.upload.enc');
    }

    public function createUpload(string $filename, string $path = '', ?int $totalSize = null, string $visibility = 'private'): string
    {
        if ($totalSize !== null && $totalSize < 0) {
            throw new \InvalidArgumentException('Storage: the declared upload size must not be negative.');
        }
        if ($totalSize !== null && $this->maxPutBytes > 0 && $totalSize > $this->maxPutBytes) {
            throw new \RuntimeException(sprintf(
                'Storage: the declared upload size of %d bytes is over the %d-byte limit.',
                $totalSize,
                $this->maxPutBytes,
            ));
        }

        $innerId = $this->resumable()->createUpload($filename, $path, null, 'private');
        $header  = $this->envelope->newHeader();

        try {
            return $this->sessions->create([
                'v'        => 1,
                'inner'    => $innerId,
                'header'   => bin2hex($header->raw),
                'total'    => $totalSize,
                'received' => 0,
                'cipher'   => 0,
                'index'    => 0,
            ]);
        } catch (\Throwable $e) {
            $this->resumable()->abortUpload($innerId);
            throw $e;
        }
    }

    public function appendChunk(string $uploadId, int $offset, string $chunk): int
    {
        return $this->sessions->exclusive($uploadId, function () use ($uploadId, $offset, $chunk): int {
            $state = $this->session($uploadId);

            if (!UploadSessions::admit($state, $offset, strlen($chunk), $this->maxPutBytes)) {
                $this->sessions->save($uploadId, $state);

                return $state['received'];
            }
            if (strlen($chunk) > Envelope::MAX_FRAME_BYTES) {
                throw new \InvalidArgumentException('Storage: a chunk may hold at most ' . Envelope::MAX_FRAME_BYTES . ' bytes.');
            }

            $header = $this->header($state);
            $bytes  = ($state['cipher'] === 0 ? $header->raw : '')
                . $this->envelope->seal($header, $state['index'], $chunk, false);

            // The inner call is idempotent on a retry: if it succeeded but the
            // save below did not, the client resends this chunk, the inner upload
            // sees bytes it already holds and acknowledges without rewriting.
            $state['cipher']   = $this->resumable()->appendChunk($state['inner'], $state['cipher'], $bytes);
            $state['index']   += 1;
            $state['received'] += strlen($chunk);
            $this->sessions->save($uploadId, $state);

            return $state['received'];
        });
    }

    public function uploadedBytes(string $uploadId): int
    {
        return $this->session($uploadId)['received'];
    }

    public function completeUpload(string $uploadId): string
    {
        return $this->sessions->exclusive($uploadId, function () use ($uploadId): string {
            $state = $this->session($uploadId);

            if ($state['total'] !== null && $state['received'] !== $state['total']) {
                throw new \InvalidArgumentException(sprintf(
                    'Storage: the upload has %d of its declared %d bytes; send the rest before completing it.',
                    $state['received'],
                    $state['total'],
                ));
            }

            // The terminator. Without a final frame a reader refuses the object as
            // truncated, which is what makes a cut-short upload detectable later.
            $header = $this->header($state);
            $bytes  = ($state['cipher'] === 0 ? $header->raw : '')
                . $this->envelope->seal($header, $state['index'], '', true);
            $this->resumable()->appendChunk($state['inner'], $state['cipher'], $bytes);

            $key = $this->resumable()->completeUpload($state['inner']);
            $this->sessions->forget($uploadId);

            return $key;
        });
    }

    public function abortUpload(string $uploadId): void
    {
        if (!UploadSessions::isValidId($uploadId)) {
            return;
        }

        try {
            $state = $this->sessions->load($uploadId);
            $this->resumable()->abortUpload((string) $state['inner']);
        } catch (\RuntimeException) {
            // Already expired or aborted. The inner adapter's own sweep owns what is left.
        }
        $this->sessions->forget($uploadId);
    }

    /** @return array{v: int, inner: string, header: string, total: ?int, received: int, cipher: int, index: int} */
    private function session(string $uploadId): array
    {
        /** @var array{v: int, inner: string, header: string, total: ?int, received: int, cipher: int, index: int} */
        return $this->sessions->load($uploadId);
    }

    /** @param array{header: string} $state */
    private function header(array $state): EnvelopeHeader
    {
        $raw    = hex2bin($state['header']);
        $stream = fopen('php://memory', 'w+b');
        if ($raw === false || $stream === false) {
            throw new \RuntimeException('Storage: the upload session is damaged.');
        }
        fwrite($stream, $raw);
        rewind($stream);
        try {
            return Envelope::readHeader($stream) ?? throw new \RuntimeException('Storage: the upload session is damaged.');
        } finally {
            fclose($stream);
        }
    }

    private function resumable(): ResumableStorage
    {
        /** @var ResumableStorage $inner */
        $inner = $this->inner;

        return $inner;
    }
}

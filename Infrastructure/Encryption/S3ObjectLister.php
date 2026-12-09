<?php

declare(strict_types=1);

namespace Plugins\Storage\Infrastructure\Encryption;

use Aws\S3\S3Client;

/** Lists a bucket with ListObjectsV2, which already returns keys in ascending byte order. */
final class S3ObjectLister implements ObjectLister
{
    public function __construct(
        private readonly S3Client $client,
        private readonly string $bucket,
    ) {}

    public function keys(string $prefix = '', string $after = ''): iterable
    {
        $prefix = ltrim(str_replace('\\', '/', $prefix), '/');
        $token  = null;

        do {
            $args = ['Bucket' => $this->bucket];
            if ($prefix !== '') {
                $args['Prefix'] = $prefix;
            }
            if ($token !== null) {
                $args['ContinuationToken'] = $token;
            } elseif ($after !== '') {
                // Only on the first request: afterwards the token carries the position.
                $args['StartAfter'] = $after;
            }

            $page = $this->client->listObjectsV2($args);
            foreach ($page['Contents'] ?? [] as $object) {
                $key = (string) $object['Key'];
                // A "folder" placeholder is a zero-byte key ending in "/", not an object.
                if (!str_ends_with($key, '/')) {
                    yield $key;
                }
            }

            $token = ($page['IsTruncated'] ?? false) ? (string) $page['NextContinuationToken'] : null;
        } while ($token !== null);
    }
}

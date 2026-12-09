<?php

declare(strict_types=1);

namespace Plugins\Storage\Infrastructure\Encryption;

/**
 * Enumerate the objects of one bucket, for the administrative commands.
 *
 * StoragePort has no listing — nothing in a request path should walk a bucket —
 * so the commands that must (rekey) take this instead of widening the port.
 */
interface ObjectLister
{
    /**
     * Object keys under $prefix, in ascending BYTE order of the key, strictly
     * after $after when it is not ''. The order is what makes `--after` a valid
     * resume point: it must be the same on every run and every backend.
     *
     * In-flight upload data and hidden files are not objects and are not listed.
     *
     * @return iterable<string>
     */
    public function keys(string $prefix = '', string $after = ''): iterable;
}

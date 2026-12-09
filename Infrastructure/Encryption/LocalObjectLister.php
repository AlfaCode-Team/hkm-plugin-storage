<?php

declare(strict_types=1);

namespace Plugins\Storage\Infrastructure\Encryption;

/**
 * Lists the files under the local storage root.
 *
 * Keys are collected and sorted before the first is returned: a directory walk
 * visits "a/b" before "a.b" (it descends), while byte order puts "a.b" first, and
 * resuming with `--after` needs the order S3 would give. The cost is one string
 * per object in memory, which is fine for an administrative command.
 *
 * Symlinks, and any key with a dot-prefixed segment — which covers the adapter's
 * `.resumable` chunk directory and its `.<hex>.tmp` in-flight writes — are skipped.
 */
final class LocalObjectLister implements ObjectLister
{
    public function __construct(private readonly string $root) {}

    public function keys(string $prefix = '', string $after = ''): iterable
    {
        $root = realpath($this->root);
        if ($root === false || !is_dir($root)) {
            throw new \RuntimeException('Storage: the local storage root does not exist.');
        }

        $prefix = trim(str_replace('\\', '/', $prefix), '/');
        if (in_array('..', explode('/', $prefix), true)) {
            throw new \InvalidArgumentException('Storage: the prefix must not contain "..".');
        }

        $start = $prefix === '' ? $root : $root . '/' . $prefix;
        if (!is_dir($start)) {
            return;
        }

        $keys = [];
        $iterator = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($start, \FilesystemIterator::SKIP_DOTS),
        );
        /** @var \SplFileInfo $file */
        foreach ($iterator as $file) {
            $key = str_replace(\DIRECTORY_SEPARATOR, '/', substr($file->getPathname(), strlen($root) + 1));
            if ($file->isLink() || !$file->isFile() || self::hidden($key)) {
                continue;
            }
            if ($after !== '' && strcmp($key, $after) <= 0) {
                continue;
            }
            $keys[] = $key;
        }

        sort($keys, SORT_STRING);

        yield from $keys;
    }

    private static function hidden(string $key): bool
    {
        foreach (explode('/', $key) as $segment) {
            if ($segment !== '' && $segment[0] === '.') {
                return true;
            }
        }

        return false;
    }
}

<?php

declare(strict_types=1);

namespace Tests\Unit\Plugins\Storage\Support;

use AlfacodeTeam\PhpServicePlatform\Kernel\Ports\StoragePort;

/**
 * Wraps a real adapter, counts every write that reaches it, and can run a hook
 * just before the Nth read — to model another writer getting in between.
 */
final class SpyStorage implements StoragePort
{
    public int $writes = 0;

    public int $reads = 0;

    /** @var array<int, callable> read number => callback, run before that read */
    public array $beforeRead = [];

    public function __construct(public readonly StoragePort $inner) {}

    public function store(string $contents, string $filename, string $path = '', string $visibility = 'private'): string
    {
        $this->writes++;

        return $this->inner->store($contents, $filename, $path, $visibility);
    }

    public function storeStream($resource, string $filename, string $path = '', string $visibility = 'private'): string
    {
        $this->writes++;

        return $this->inner->storeStream($resource, $filename, $path, $visibility);
    }

    public function get(string $path): string
    {
        return $this->inner->get($path);
    }

    public function readStream(string $path)
    {
        $this->reads++;
        if (isset($this->beforeRead[$this->reads])) {
            ($this->beforeRead[$this->reads])();
        }

        return $this->inner->readStream($path);
    }

    public function temporaryUrl(string $path, int $expiresInSeconds = 3600): string
    {
        return $this->inner->temporaryUrl($path, $expiresInSeconds);
    }

    public function exists(string $path): bool
    {
        return $this->inner->exists($path);
    }

    public function delete(string $path): bool
    {
        $this->writes++;

        return $this->inner->delete($path);
    }
}

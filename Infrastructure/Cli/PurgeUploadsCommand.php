<?php

declare(strict_types=1);

namespace Plugins\Storage\Infrastructure\Cli;

use AlfacodeTeam\PhpIoCli\AbstractCommand;

/**
 * storage:uploads:purge — release the chunk data of resumable uploads that nobody
 * finished.
 *
 * An upload session expires from the cache by itself; the chunk bytes it was
 * collecting (a part file on the local disk, a multipart upload in the bucket) do
 * not. This is what removes them. Run it from cron, for instance hourly.
 *
 *   hkm storage:uploads:purge             # count what would be released
 *   hkm storage:uploads:purge --commit    # release it
 *
 * Only uploads quiet for longer than STORAGE_UPLOAD_TTL are touched, so an upload
 * that is still progressing is never cut off. Off by default (like every other
 * destructive storage command): it reports and stops until told to proceed.
 */
final class PurgeUploadsCommand extends AbstractCommand
{
    /** @param \Closure(): object{purgeAbandoned: callable} $target the adapter; must have purgeAbandoned(bool $dryRun) */
    public function __construct(private readonly \Closure $target)
    {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->name        = 'storage:uploads:purge';
        $this->description = 'Release the chunk data of abandoned resumable uploads (dry run unless --commit)';

        $this->addOption('commit', '', 'Release them. Without it, only count');
    }

    protected function handle(): int
    {
        try {
            $adapter = ($this->target)();
        } catch (\Throwable $e) {
            $this->error('Storage is not usable (' . $e::class . ').');

            return self::FAILURE;
        }

        $commit = $this->hasOption('commit');

        try {
            /** @phpstan-ignore-next-line the closure's contract names the method */
            $count = $adapter->purgeAbandoned(!$commit);
        } catch (\Throwable $e) {
            $this->error('The sweep failed (' . $e::class . ').');

            return self::FAILURE;
        }

        $this->success(sprintf(
            '%s %d abandoned upload(s).',
            $commit ? 'Released' : 'Found',
            $count,
        ));
        if (!$commit && $count > 0) {
            $this->muted('Nothing was released. Re-run with --commit.');
        }

        return self::SUCCESS;
    }
}

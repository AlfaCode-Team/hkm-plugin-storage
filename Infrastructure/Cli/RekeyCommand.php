<?php

declare(strict_types=1);

namespace Plugins\Storage\Infrastructure\Cli;

use AlfacodeTeam\PhpIoCli\AbstractCommand;
use Plugins\Storage\Infrastructure\Encryption\EncryptingStorage;
use Plugins\Storage\Infrastructure\Encryption\EnvelopeException;
use Plugins\Storage\Infrastructure\Encryption\ObjectLister;
use Plugins\Storage\Infrastructure\Encryption\ObjectState;
use Plugins\Storage\Infrastructure\Encryption\RewriteOutcome;

/**
 * storage:rekey — re-encrypt the objects of an encrypted bucket that were written
 * under an older key version, so the old key can be retired.
 *
 *   hkm storage:rekey                      # COUNT what would change. Writes nothing.
 *   hkm storage:rekey --verify             # also decrypt every one of them. Still writes nothing.
 *   hkm storage:rekey --commit             # re-encrypt for real
 *   hkm storage:rekey --commit --after=docs/2024/07/x.pdf   # resume after a key
 *   hkm storage:rekey --prefix=docs/       # one sub-tree
 *
 * THE DESIGN IS APPWRITE'S, ON PURPOSE (its `encryption` task):
 *  - Objects carry their key VERSION, so the current and the previous key coexist
 *    and an object under a retired version is still readable until it is rewritten.
 *  - `--commit` is OFF by default. Without it the command only counts, because a
 *    rotation tool whose default action rewrites every object is one keystroke
 *    from an outage.
 *  - Each object's raw header is read to learn its version, so a second run
 *    touches only what the first missed. Interrupted runs are therefore safe to
 *    simply start again; `--after` only saves re-reading the keys already done.
 *
 * ROTATING, step by step:
 *   1. Set APP_KEY_PREVIOUS to the old key and APP_KEY to the new one (the
 *      encrypter decrypts with either).
 *   2. Change STORAGE_ENCRYPT_KEY_VERSION to a new label. New writes use it.
 *   3. `storage:rekey`, then `storage:rekey --verify`, then `storage:rekey --commit`.
 *   4. Run `storage:rekey` again. Only when it reports nothing left to do and no
 *      failures is the old key safe to drop from APP_KEY_PREVIOUS.
 *
 * The same command ENCRYPTS legacy plaintext objects when encryption is first
 * switched on for an existing bucket.
 *
 * Output names object paths and counts. It never prints key material, ciphertext
 * or a vendor exception's text.
 */
final class RekeyCommand extends AbstractCommand
{
    /**
     * @param \Closure(): EncryptingStorage $storage built only when the command runs
     * @param \Closure(): ObjectLister      $lister
     */
    public function __construct(
        private readonly \Closure $storage,
        private readonly \Closure $lister,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this->name        = 'storage:rekey';
        $this->description = 'Re-encrypt objects written under an older key version (dry run unless --commit)';

        $this->addOption('commit', '', 'Write the re-encrypted objects. Without it, only count them');
        $this->addOption('verify', '', 'Without --commit: also decrypt each one end to end, still writing nothing');
        $this->addOption('after', '', 'Resume after this object key, the last one a previous run reported', acceptsValue: true, default: '');
        $this->addOption('prefix', '', 'Only objects under this path, e.g. docs/', acceptsValue: true, default: '');
    }

    protected function handle(): int
    {
        try {
            $storage = ($this->storage)();
            $lister  = ($this->lister)();
        } catch (\Throwable $e) {
            // Class, not message: building the storage touches the encrypter and its keys.
            $this->error('Encrypted storage is not usable (' . $e::class . '). Is STORAGE_ENCRYPT on and an EncryptionPort bound?');

            return self::FAILURE;
        }

        $commit = $this->hasOption('commit');
        $verify = $this->hasOption('verify');
        $after  = (string) $this->option('after', '');
        $prefix = (string) $this->option('prefix', '');

        $this->info(sprintf(
            '%s objects not under key version "%s"%s.',
            $commit ? 'Re-encrypting' : ($verify ? 'Verifying (dry run — nothing is written)' : 'Counting (dry run — nothing is written)'),
            $storage->keyVersion(),
            $after !== '' ? ", after {$after}" : '',
        ));

        $current = $todo = $done = $verified = $changed = $failed = $seen = 0;
        $last = '';

        try {
            foreach ($lister->keys($prefix, $after) as $key) {
                $seen++;
                $last = $key;

                try {
                    $state = $storage->inspect($key);
                } catch (EnvelopeException $e) {
                    $failed++;
                    $this->error("  {$key}: {$e->getMessage()}");
                    continue;
                } catch (\Throwable $e) {
                    $failed++;
                    $this->error("  {$key}: unreadable (" . $e::class . ')');
                    continue;
                }

                if ($state === ObjectState::Current) {
                    $current++;
                    continue;
                }
                $todo++;

                if (!$commit && !$verify) {
                    $this->muted(sprintf('  %s: %s', $key, $state === ObjectState::Plaintext ? 'not encrypted' : 'older key version'));
                    continue;
                }

                try {
                    $outcome = $storage->rewrite($key, $commit);
                } catch (EnvelopeException $e) {
                    // Do not touch it: a value that will not decrypt would be
                    // "re-encrypted" from garbage. It stays as it is, and is reported.
                    $failed++;
                    $this->error("  {$key}: {$e->getMessage()}");
                    continue;
                } catch (\Throwable $e) {
                    $failed++;
                    $this->error("  {$key}: could not be re-encrypted (" . $e::class . ')');
                    continue;
                }

                match ($outcome) {
                    RewriteOutcome::Rewritten => $done++,
                    RewriteOutcome::Verified  => $verified++,
                    RewriteOutcome::Changed   => $changed++,
                };
                if ($outcome === RewriteOutcome::Changed) {
                    $this->warning("  {$key}: changed while it was being re-encrypted — left alone; run again");
                }

                if ($seen % 100 === 0) {
                    $this->muted("  … last key: {$last}");
                }
            }
        } catch (\Throwable $e) {
            $this->error('Listing the objects failed (' . $e::class . '). Resume with --after=' . $last);

            return self::FAILURE;
        }

        $this->newLine();
        $summary = sprintf(
            'Examined %d. Already under "%s": %d. Needing work: %d.%s Failed: %d.',
            $seen,
            $storage->keyVersion(),
            $current,
            $todo,
            $commit
                ? sprintf(' Re-encrypted: %d. Changed meanwhile: %d.', $done, $changed)
                : ($verify ? sprintf(' Verified: %d.', $verified) : ''),
            $failed,
        );

        if ($failed > 0) {
            $this->error($summary);
            $this->muted('Objects that failed were not modified. Resume with --after=' . $last . ' once they are understood.');

            return self::FAILURE;
        }

        $this->success($summary);
        if (!$commit && $todo > 0) {
            $this->muted('Nothing was written. Re-run with --commit to re-encrypt them.');
        }
        if ($commit && $todo - $done === 0 && $changed === 0) {
            $this->muted('Run once more without --commit: when it reports nothing left, the previous key can be retired.');
        }

        return self::SUCCESS;
    }
}

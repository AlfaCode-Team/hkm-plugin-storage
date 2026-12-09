<?php

declare(strict_types=1);

namespace Plugins\Storage\Infrastructure\Encryption;

enum RewriteOutcome: string
{
    /** Re-encrypted under the current key version and written back. */
    case Rewritten = 'rewritten';

    /** Dry run: decrypted and re-encrypted end to end, nothing written. */
    case Verified = 'verified';

    /** Skipped: the object changed while it was being re-encrypted. A later run picks it up. */
    case Changed = 'changed';
}

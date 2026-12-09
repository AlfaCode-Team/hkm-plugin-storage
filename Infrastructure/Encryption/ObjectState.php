<?php

declare(strict_types=1);

namespace Plugins\Storage\Infrastructure\Encryption;

/** What an object in an encrypted bucket currently is, judged from its header alone. */
enum ObjectState: string
{
    /** No envelope: written before encryption was enabled (or by something else). */
    case Plaintext = 'plaintext';

    /** Written under the configured key version. */
    case Current = 'current';

    /** Written under another key version — what `storage:rekey` exists to find. */
    case Stale = 'stale';
}

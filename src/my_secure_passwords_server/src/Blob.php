<?php

declare(strict_types=1);

namespace MspServer;

/** Raw bytes that are bound to a statement as a binary large object. */
final class Blob
{
    public function __construct(public readonly string $bytes)
    {
    }
}

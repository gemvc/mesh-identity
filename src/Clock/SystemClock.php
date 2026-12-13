<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Clock;

use Gemvc\Mesh\Contracts\Support\UtcTimestamp;

/** Wall clock truncated to a whole UTC second. */
final class SystemClock implements InstantClock
{
    public function now(): UtcTimestamp
    {
        $now = new \DateTimeImmutable('now', new \DateTimeZone('UTC'));

        return UtcTimestamp::parse($now->format('Y-m-d\TH:i:s\Z'));
    }
}

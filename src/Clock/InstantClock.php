<?php

declare(strict_types=1);

namespace Gemvc\Mesh\Identity\Clock;

use Gemvc\Mesh\Contracts\Support\UtcTimestamp;

/** The instant an authority or verifier treats as now. */
interface InstantClock
{
    public function now(): UtcTimestamp;
}

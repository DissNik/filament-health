<?php

namespace Dissnik\FilamentHealth\Support;

use Carbon\CarbonImmutable;

final class Deployment
{
    public static function time(): ?CarbonImmutable
    {
        $stamp = trim((string) @file_get_contents(base_path('DEPLOYED_AT'), false, null, 0, 32));

        return preg_match('/^[1-9][0-9]{9}$/D', $stamp) && (int) $stamp <= time()
            ? CarbonImmutable::createFromTimestamp((int) $stamp, date_default_timezone_get()) : null;
    }
}

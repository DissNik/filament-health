<?php

namespace Dissnik\FilamentHealth\Support;

use Illuminate\Support\Collection;
use Spatie\Health\Enums\Status;

class ChecksNeedingAttention
{
    /**
     * @param  Collection<int, HealthCard>  $cards
     * @return Collection<int, HealthCard>
     */
    public static function from(Collection $cards): Collection
    {
        $priority = array_flip(self::statuses());

        return $cards
            ->whereInStrict('status', array_keys($priority))
            ->sortBy(fn (HealthCard $check): int => $priority[$check->status]);
    }

    /** @return list<int|string> */
    public static function statuses(): array
    {
        $statuses = [Status::failed()->value, Status::crashed()->value, Status::warning()->value];

        if (config('health.treat_skipped_as_failure', true)) {
            $statuses[] = Status::skipped()->value;
        }

        return $statuses;
    }
}

<?php

namespace Dissnik\FilamentHealth\Checks;

use Spatie\Health\Checks\Check;
use Spatie\Health\Checks\Result;
use Spatie\Health\Enums\Status;
use Throwable;

class NpmUpdatesCheck extends Check
{
    public function run(): Result
    {
        try {
            $report = app(DependencyReports::class)->npmUpdates();
            $updates = array_map(fn (array $package): string => $package['name'] . ' — ' . $package['version'] . ' → ' . $package['latest'], $report['locked']);
        } catch (Throwable $exception) {
            DependencyFailure::log('NpmUpdates', $exception);

            return new Result(Status::from('crashed'), __('filament-spatie-health::checks.updates_failed'));
        }

        $result = Result::make()->meta(['version_count' => count($updates), 'maintenance' => $updates !== [], 'packages' => $report['locked']]);

        return $updates === []
            ? $result->ok(trans_choice('filament-spatie-health::checks.updates', 0))
            : $result->shortSummary(trans_choice('filament-spatie-health::checks.updates', count($updates)))->warning(implode("\n", $updates));
    }
}

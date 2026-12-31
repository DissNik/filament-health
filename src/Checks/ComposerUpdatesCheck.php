<?php

namespace Dissnik\FilamentHealth\Checks;

use Spatie\Health\Checks\Check;
use Spatie\Health\Checks\Result;
use Spatie\Health\Enums\Status;
use Throwable;

class ComposerUpdatesCheck extends Check
{
    public function run(): Result
    {
        try {
            $report = app(DependencyReports::class)->composerUpdates();
            $warnings = array_map(fn (array $package): string => __('filament-spatie-health::checks.blocked', ['package' => $package['name'] . ' ' . $package['version']]), $report['blocked']);
            $updates = array_map(fn (array $package): string => $package['name'] . ' — ' . $package['version'] . ' → ' . $package['latest'], $report['locked']);
        } catch (Throwable $exception) {
            DependencyFailure::log('ComposerUpdates', $exception);

            return new Result(Status::from('crashed'), __('filament-spatie-health::checks.updates_failed'));
        }

        $blocked = array_map(fn (array $package): array => $package + ['blocked' => true], $report['blocked']);
        $result = Result::make()->meta(['package_count' => count($updates), 'maintenance' => $warnings === [] && $updates !== [], 'packages' => [...$blocked, ...$report['locked']]]);

        return $updates === [] && $warnings === []
            ? $result->ok(trans_choice('filament-spatie-health::checks.updates', 0))
            : $result->shortSummary(trans_choice('filament-spatie-health::checks.updates', count($updates)))->warning(implode("\n", [...$warnings, ...$updates]));
    }
}

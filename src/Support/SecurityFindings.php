<?php

namespace Dissnik\FilamentHealth\Support;

use Spatie\Health\Checks\Result;

final class SecurityFindings
{
    /** @param list<array{severity: ?string, message: string}> $findings */
    public static function result(Result $result, array $findings, string $prefix = ''): Result
    {
        $summary = $prefix . trans_choice('filament-spatie-health::checks.findings', count($findings));

        if ($findings === []) {
            return $result->ok($summary);
        }

        $messages = [];
        $critical = false;
        foreach ($findings as $finding) {
            $severity = strtolower($finding['severity'] ?? '');
            $critical = $critical || in_array($severity, ['high', 'critical'], true);
            $level = match ($severity) {
                'low', 'high', 'critical' => $severity,
                'medium', 'moderate' => 'medium',
                default => 'unknown',
            };
            $messages[] = __('filament-spatie-health::checks.severity.' . $level) . ' · ' . $finding['message'];
        }

        $result->shortSummary($summary);
        $message = implode("\n", $messages);

        return $critical ? $result->failed($message) : $result->warning($message);
    }
}

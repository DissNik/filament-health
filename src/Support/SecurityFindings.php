<?php

namespace Dissnik\FilamentHealth\Support;

use Spatie\Health\Checks\Result;

final class SecurityFindings
{
    public static function level(string $severity): string
    {
        $severity = strtolower($severity);

        return match ($severity) {
            'low', 'high', 'critical' => $severity,
            'medium', 'moderate' => 'medium',
            default => 'unknown',
        };
    }

    /** @param list<array{severity: ?string, cvss?: ?float, message: string}> $findings */
    public static function result(Result $result, array $findings, string $prefix = ''): Result
    {
        $summary = $prefix . trans_choice('filament-spatie-health::checks.findings', count($findings));

        if ($findings === []) {
            return $result->ok($summary);
        }

        $messages = [];
        $critical = false;
        $scores = [];
        foreach ($findings as $finding) {
            $level = self::level($finding['severity'] ?? '');
            $critical = $critical || in_array($level, ['high', 'critical'], true);
            $label = __('filament-spatie-health::checks.severity.' . $level);
            if (isset($finding['cvss'])) {
                $scores[] = $finding['cvss'];
                $label .= ' · CVSS ' . number_format($finding['cvss'], 1) . '/10';
            }
            $messages[] = $label . ' · ' . $finding['message'];
        }

        if ($scores !== []) {
            $result->appendMeta(['cvss_max' => max($scores)]);
        }
        $result->shortSummary($summary);
        $message = implode("\n", $messages);

        return $critical ? $result->failed($message) : $result->warning($message);
    }
}

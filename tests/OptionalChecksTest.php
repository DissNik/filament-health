<?php

namespace Dissnik\FilamentHealth\Tests;

use Dissnik\FilamentHealth\Checks\LinuxMemoryCheck;
use Dissnik\FilamentHealth\Checks\SslCertificateCheck;
use Dissnik\FilamentHealth\Support\SecurityFindings;
use Spatie\Health\Checks\Result;

class OptionalChecksTest extends TestCase
{
    public function test_certificate_status_distinguishes_invalid_and_unavailable_certificates(): void
    {
        $this->freezeTime();
        $check = new class extends SslCertificateCheck
        {
            public int | false | null $expires = null;

            protected function certificateExpiration(string $host): int | false | null
            {
                return $this->expires;
            }
        };
        $check->host('example.org');
        self::assertSame('crashed', $check->run()->status->value);
        $check->expires = false;
        self::assertSame('failed', $check->run()->status->value);
        foreach ([3 => 'failed', 4 => 'warning', 14 => 'warning', 15 => 'ok'] as $days => $expected) {
            $check->expires = now()->addDays($days)->getTimestamp();
            self::assertSame($expected, $check->run()->status->value);
        }
    }

    public function test_memory_uses_available_and_rejects_missing_or_inconsistent_samples(): void
    {
        $check = new class extends LinuxMemoryCheck
        {
            public string $info = '';

            protected function memoryInfo(): string
            {
                return $this->info;
            }
        };
        $check->thresholds(85, 95);
        self::assertSame('crashed', $check->run()->status->value);
        foreach ([20 => 'ok', 15 => 'warning', 5 => 'failed', 110 => 'crashed'] as $available => $expected) {
            $check->info = "MemTotal: 100 kB\nMemFree: 1 kB\nMemAvailable: {$available} kB\n";
            self::assertSame($expected, $check->run()->status->value);
        }
    }

    public function test_only_high_and_critical_findings_fail_and_counts_are_localized(): void
    {
        app()->setLocale('ru');
        $findings = [];
        foreach (['low', null, 'moderate', 'medium', 'high'] as $severity) {
            $findings[] = ['severity' => $severity, 'message' => 'Advisory'];
            $result = SecurityFindings::result(Result::make(), $findings);
            self::assertSame($severity === 'high' ? 'failed' : 'warning', $result->status->value);
            self::assertSame(match (count($findings)) {
                1 => 'Обнаружена 1 уязвимость',
                5 => 'Обнаружено 5 уязвимостей',
                default => 'Обнаружено ' . count($findings) . ' уязвимости',
            }, $result->shortSummary);
        }
        self::assertSame('failed', SecurityFindings::result(Result::make(), [['severity' => 'critical', 'message' => 'Advisory']])->status->value);
    }
}

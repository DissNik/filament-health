<?php

namespace Dissnik\FilamentHealth\Checks;

use Dissnik\FilamentHealth\Support\PhpAdvisories;
use Dissnik\FilamentHealth\Support\SecurityFindings;
use Exception;
use Spatie\Health\Checks\Check;
use Spatie\Health\Checks\Result;
use Spatie\Health\Enums\Status;

class PhpRuntimeSecurityCheck extends Check
{
    public function run(): Result
    {
        $sapi = PHP_SAPI === 'fpm-fcgi' ? 'PHP-FPM' : strtoupper(PHP_SAPI);
        $runtime = 'PHP ' . PHP_VERSION . ' (' . $sapi . ')';
        $version = PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION . '.' . PHP_RELEASE_VERSION;
        $findings = [];

        try {
            foreach ((new PhpAdvisories)->affected($version) as $id => $advisory) {
                $fix = $advisory['fix'];
                $findings[] = [
                    'cvss' => $advisory['cvss'],
                    'severity' => $advisory['severity'],
                    'message' => $fix === null ? $id : __('filament-spatie-health::checks.fixed', ['id' => $id, 'version' => $fix]),
                ];
            }
        } catch (Exception) {
            return new Result(Status::from('crashed'), $runtime . ' · ' . __('filament-spatie-health::checks.audit_failed'));
        }

        $result = Result::make()->meta(['finding_count' => count($findings), 'runtime' => $runtime]);

        return SecurityFindings::result($result, $findings, $runtime . ' · ');
    }
}

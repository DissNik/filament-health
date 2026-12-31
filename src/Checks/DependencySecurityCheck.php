<?php

namespace Dissnik\FilamentHealth\Checks;

use Dissnik\FilamentHealth\Support\Cvss;
use Dissnik\FilamentHealth\Support\SecurityFindings;
use Illuminate\Support\Facades\Validator;
use Spatie\Health\Checks\Check;
use Spatie\Health\Checks\Result;
use Spatie\Health\Enums\Status;
use Throwable;

class DependencySecurityCheck extends Check
{
    protected bool $usesNpm = false;

    public function npm(): static
    {
        $this->usesNpm = true;

        return $this;
    }

    public function run(): Result
    {
        $check = $this->usesNpm ? 'NpmSecurity' : 'ComposerSecurity';

        try {
            $findings = $this->usesNpm ? $this->npmFindings() : $this->composerFindings();
        } catch (Throwable $exception) {
            DependencyFailure::log($check, $exception);

            return new Result(Status::from('crashed'), __('filament-spatie-health::checks.audit_failed'));
        }

        $packages = array_column($findings, 'package');
        if ($packages !== []) {
            try {
                $versions = app(DependencyReports::class)->versions($this->usesNpm);
                foreach ($packages as $index => $package) {
                    if (isset($versions[$package['name']])) {
                        $packages[$index]['version'] = $versions[$package['name']];
                    }
                }
            } catch (Throwable $exception) {
                DependencyFailure::log($check, $exception, versions: true);
            }
        }
        $result = Result::make()->meta(['finding_count' => count($findings), 'packages' => $packages]);

        return SecurityFindings::result($result, array_map(static fn (array $finding): array => [
            'severity' => $finding['package']['severity'] ?? null,
            'cvss' => $finding['package']['cvss'] ?? null,
            'message' => $finding['message'],
        ], $findings));
    }

    /** @return list<array{message:string,package:array{name:string,advisory?:?string,severity?:?string,via?:string,cvss?:float,title?:string,url?:string}}> */
    private function composerFindings(): array
    {
        $report = app(DependencyReports::class)->composer();
        Validator::make($report, [
            'advisories' => 'present|array',
            'advisories.*' => 'array',
            'advisories.*.*.title' => 'required|string',
            'advisories.*.*.advisoryId' => 'required|string',
            'advisories.*.*.severity' => 'nullable|string',
            'advisories.*.*.cve' => 'nullable|string',
            'advisories.*.*.link' => 'required|string',
        ])->validate();
        /** @var array{advisories: array<string, list<array{title: string, advisoryId: string, cve?: ?string, link: string, severity?:string}>>} $report */
        $cvss = new Cvss;
        $findings = [];
        foreach ($report['advisories'] as $package => $advisories) {
            foreach ($advisories as $advisory) {
                $score = $cvss->dependency($advisory, $advisory['link']);
                $id = $advisory['cve'] ?? $advisory['advisoryId'];
                $findings[] = [
                    'message' => $package . ' — ' . $id . ' — ' . $advisory['title'] . ' — ' . $advisory['link'],
                    'package' => [
                        'name' => $package, 'advisory' => $id, 'severity' => $advisory['severity'] ?? null,
                        'title' => $advisory['title'], 'url' => $advisory['link'],
                        ...($score !== null ? ['cvss' => $score] : []),
                    ],
                ];
            }
        }

        return $findings;
    }

    /** @return list<array{message:string,package:array{name:string,advisory?:?string,severity?:?string,via?:string,cvss?:float,title?:string,url?:string}}> */
    private function npmFindings(): array
    {
        $report = app(DependencyReports::class)->npmAudit();
        Validator::make($report, [
            'auditReportVersion' => 'required|integer|in:2',
            'vulnerabilities' => 'present|array',
            'vulnerabilities.*.severity' => 'nullable|string',
            'vulnerabilities.*.via' => 'required|array|min:1',
            'vulnerabilities.*.via.*' => ['required', static function (string $attribute, mixed $value, \Closure $fail): void {
                if (! is_string($value) && (! is_array($value) || ! is_string($value['title'] ?? null) || ! is_string($value['url'] ?? null) || (isset($value['severity']) && ! is_string($value['severity'])))) {
                    $fail('Invalid advisory.');
                }
            }],
        ])->validate();
        /** @var array{vulnerabilities: array<string, array{severity?: ?string, via: list<string|array{title: string, url: string, severity?:string}>}>} $report */
        $cvss = new Cvss;
        $findings = [];
        foreach ($report['vulnerabilities'] as $package => $vulnerability) {
            foreach ($vulnerability['via'] as $advisory) {
                if (is_string($advisory)) {
                    $findings[] = [
                        'message' => __('filament-spatie-health::checks.via', ['package' => $package, 'via' => $advisory]),
                        'package' => ['name' => $package, 'via' => $advisory, 'severity' => $vulnerability['severity'] ?? null],
                    ];

                    continue;
                }

                $score = $cvss->dependency($advisory, $advisory['url']);
                preg_match('~/(GHSA-[a-zA-Z0-9-]+)/*$~D', $advisory['url'], $matches);
                $findings[] = [
                    'message' => $package . ' — ' . $advisory['title'] . ' — ' . $advisory['url'],
                    'package' => [
                        'name' => $package, 'advisory' => $matches[1] ?? null, 'severity' => $advisory['severity'] ?? $vulnerability['severity'] ?? null,
                        'title' => $advisory['title'], 'url' => $advisory['url'],
                        ...($score !== null ? ['cvss' => $score] : []),
                    ],
                ];
            }
        }

        return $findings;
    }
}

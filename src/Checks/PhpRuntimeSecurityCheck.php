<?php

namespace Dissnik\FilamentHealth\Checks;

use Composer\Semver\Semver;
use Dissnik\FilamentHealth\Support\Cvss;
use Dissnik\FilamentHealth\Support\SecurityFindings;
use Exception;
use Generator;
use GuzzleHttp\Psr7\Header;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Validator;
use RuntimeException;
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
            foreach ($this->advisories() as $advisory) {
                if (isset($advisory['withdrawn_at'])) {
                    continue;
                }

                foreach ($advisory['vulnerabilities'] as $range) {
                    if (! Semver::satisfies($version, $range['vulnerable_version_range'])) {
                        continue;
                    }

                    $id = trim($advisory['cve_id'] ?? '') ?: $advisory['ghsa_id'];
                    $fix = trim($range['patched_versions'] ?? '');
                    $findings[$id] = [
                        'cvss' => Cvss::score($advisory),
                        'severity' => $advisory['severity'] ?? null,
                        'message' => $fix === '' || $fix === 'None' ? $id : __('filament-spatie-health::checks.fixed', ['id' => $id, 'version' => $fix]),
                    ];

                    break;
                }
            }
        } catch (Exception) {
            return new Result(Status::from('crashed'), $runtime . ' · ' . __('filament-spatie-health::checks.audit_failed'));
        }

        $result = Result::make()->meta(['finding_count' => count($findings), 'runtime' => $runtime]);

        return SecurityFindings::result($result, array_values($findings), $runtime . ' · ');
    }

    /** @return Generator<int, array{ghsa_id: string, severity?: ?string, cve_id?: ?string, withdrawn_at?: ?string, vulnerabilities: list<array{vulnerable_version_range: string, patched_versions?: ?string}>}> */
    private function advisories(): Generator
    {
        $after = null;
        $seen = [];
        while (true) {
            $response = Http::accept('application/vnd.github+json')->withoutRedirecting()->connectTimeout(3)->timeout(10)
                ->get('https://api.github.com/repos/php/php-src/security-advisories', [
                    'state' => 'published', 'per_page' => 100, 'after' => $after,
                ])->throwUnlessStatus(200);

            /** @var array{advisories: list<array{ghsa_id: string, severity?: ?string, cve_id?: ?string, withdrawn_at?: ?string, vulnerabilities: list<array{vulnerable_version_range: string, patched_versions?: ?string}>}>} $page */
            $page = Validator::make(['advisories' => $response->json()], [
                'advisories' => 'required|list',
                'advisories.*.cvss' => 'nullable',
                'advisories.*.cvss_severities' => 'nullable',
                'advisories.*.ghsa_id' => 'required|string',
                'advisories.*.severity' => 'nullable|string',
                'advisories.*.cve_id' => 'nullable|string',
                'advisories.*.withdrawn_at' => 'nullable|string',
                'advisories.*.vulnerabilities' => 'required|list',
                'advisories.*.vulnerabilities.*.vulnerable_version_range' => 'required|string',
                'advisories.*.vulnerabilities.*.patched_versions' => 'nullable|string',
            ])->validate();

            yield from $page['advisories'];

            $after = $this->nextCursor($response->header('Link'));
            if ($after === null) {
                return;
            }
            if (isset($seen[$after])) {
                throw new RuntimeException('Repeated PHP advisory page.');
            }
            $seen[$after] = true;
        }
    }

    private function nextCursor(string $header): ?string
    {
        foreach (Header::parse($header) as $link) {
            if (! is_array($link) || ($link['rel'] ?? null) !== 'next' || ! is_string($link[0] ?? null)) {
                continue;
            }

            parse_str((string) parse_url(trim($link[0], '<>'), PHP_URL_QUERY), $query);
            $cursor = $query['after'] ?? null;
            if (! is_string($cursor) || $cursor === '') {
                throw new RuntimeException('Missing cursor for the next PHP advisory page.');
            }

            return $cursor;
        }

        return null;
    }
}

<?php

namespace Dissnik\FilamentHealth\Support;

use Exception;
use Generator;
use Illuminate\Http\Client\PendingRequest;
use Illuminate\Support\Facades\Http;
use RuntimeException;

/**
 * @phpstan-type Advisory array{fix: ?string, severity: ?string, cvss: ?float}
 */
final class PhpAdvisories
{
    private const SOURCE = 'https://vulnerability.circl.lu/api/vulnerability/search/PHP%20Group/PHP';

    // PHP.net links these two fixes to original issue reports instead of the published advisories.
    private const ISSUE_BULLETINS = [
        'CVE-2026-12184' => 'GHSA-mhmq-mmqj-2v39',
        'CVE-2026-14355' => 'GHSA-7jrw-539f-x6vr',
    ];

    /** @return array<string, Advisory> */
    public function affected(string $version): array
    {
        $findings = [];
        $known = [];
        foreach ($this->records() as $id => $cna) {
            // The same CVE record can be indexed by NVD and CVE List.
            if (isset($known[$id])) {
                continue;
            }
            $known[$id] = true;
            $ghsa = $this->advisoryId($cna['references'] ?? []);
            if ($ghsa !== null) {
                $known[$ghsa] = true;
            }
            foreach ($this->ranges($cna['affected'] ?? null) as $range) {
                if (! $this->matches($version, $range)) {
                    continue;
                }

                $risk = $this->risk($cna['metrics'] ?? []);
                if ($risk['cvss'] === null && $ghsa !== null) {
                    $risk = $this->bulletin($ghsa);
                    if ($risk === null) {
                        continue;
                    }
                }
                $findings[$id] = ['fix' => $range['lessThan'] ?? null] + $risk;
            }
        }

        // Include php-src fixes missing from the product index, once per release branch.
        foreach ($this->fixes($version) as $id => $fix) {
            if (isset($known[$id])) {
                continue;
            }
            $reference = self::ISSUE_BULLETINS[$id] ?? $id;
            if (($risk = $this->bulletin($reference)) !== null) {
                $findings[$id] = ['fix' => $fix] + $risk;
            }
        }

        return $findings;
    }

    private function request(): PendingRequest
    {
        return Http::withoutRedirecting()->connectTimeout(3)->timeout(10);
    }

    /** @return Generator<string, array<array-key, mixed>> */
    private function records(): Generator
    {
        $seen = [];
        $total = null;
        $size = null;
        for ($page = 1; ; $page++) {
            $data = $this->request()->acceptJson()
                ->get(self::SOURCE, ['per_page' => 100, 'page' => $page])->throwUnlessStatus(200)->json();
            if (! is_array($data) || ($data['page'] ?? null) !== $page || ! is_array($data['results'] ?? null)) {
                throw new RuntimeException('Invalid PHP advisory page.');
            }
            $total ??= $data['total_count'] ?? null;
            $size ??= $data['page_size'] ?? null;
            if (! is_int($total) || $total < 1 || ! is_int($size) || $size < 1 || $total > 100 * $size
                || $total !== ($data['total_count'] ?? null) || $size !== ($data['page_size'] ?? null)) {
                throw new RuntimeException('Invalid PHP advisory pagination.');
            }

            $count = 0;
            foreach ($data['results'] as $source => $entries) {
                if (! is_array($entries)) {
                    throw new RuntimeException('Invalid PHP advisory group.');
                }
                foreach ($entries as $entry) {
                    $id = data_get($entry, '1.cveMetadata.cveId');
                    $state = data_get($entry, '1.cveMetadata.state');
                    if (! is_string($id) || ! preg_match('/^CVE-\d{4}-\d+$/D', $id)
                        || ! is_array($entry) || strtolower($id) !== ($entry[0] ?? null)
                        || isset($seen[$source][$id]) || ! in_array($state, ['PUBLISHED', 'REJECTED'], true)) {
                        throw new RuntimeException('Invalid or repeated PHP advisory.');
                    }
                    $count++;
                    $seen[$source][$id] = true;
                    if ($state === 'REJECTED') {
                        continue;
                    }
                    $cna = data_get($entry, '1.containers.cna');
                    if (! is_array($cna)) {
                        throw new RuntimeException('Missing PHP advisory data.');
                    }
                    yield $id => $cna;
                }
            }
            if ($count !== min($size, $total - ($page - 1) * $size)) {
                throw new RuntimeException('Incomplete PHP advisory page.');
            }
            if ($page * $size >= $total) {
                return;
            }
        }
    }

    /** @return Generator<int, array{version: string, lessThan?: string, lessThanOrEqual?: string}> */
    private function ranges(mixed $affected): Generator
    {
        $found = false;
        foreach (is_array($affected) ? $affected : [] as $product) {
            if (! is_array($product) || ($product['vendor'] ?? null) !== 'PHP Group' || ($product['product'] ?? null) !== 'PHP') {
                continue;
            }
            if (empty($product['versions']) || ! is_array($product['versions'])) {
                throw new RuntimeException('Missing PHP version ranges.');
            }
            $found = true;
            foreach ($product['versions'] as $range) {
                if (! is_array($range) || ! is_string($range['version'] ?? null) || ($range['status'] ?? null) !== 'affected'
                    || isset($range['changes']) || isset($range['lessThan'], $range['lessThanOrEqual'])) {
                    throw new RuntimeException('Unsupported PHP version range.');
                }
                // Legacy PHP 7 records also contain free-form prose instead of bounds.
                if (preg_match('/^7\.\d+\.x (?:below|<) 7\./i', $range['version'])) {
                    continue;
                }
                foreach (['lessThan', 'lessThanOrEqual'] as $key) {
                    if (array_key_exists($key, $range) && (! is_string($range[$key]) || ! preg_match('/^\d+\.\d+\.\d+$/D', $range[$key]))) {
                        throw new RuntimeException('Invalid PHP patch version.');
                    }
                }
                /** @var array{version: string, lessThan?: string, lessThanOrEqual?: string} $range */
                yield $range;
            }
        }
        if (! $found) {
            throw new RuntimeException('Missing PHP product.');
        }
    }

    /** @param array{version: string, lessThan?: string, lessThanOrEqual?: string} $range */
    private function matches(string $version, array $range): bool
    {
        $lower = $range['version'];
        $wildcard = preg_match('/^(\d+\.\d+)\.[xX*]$/D', $lower, $branch);
        if ($wildcard) {
            if (! str_starts_with($version, $branch[1] . '.')) {
                return false;
            }
        } elseif ($lower !== '0' && ! preg_match('/^\d+\.\d+\.\d+$/D', $lower)) {
            throw new RuntimeException('Invalid PHP version.');
        } elseif (version_compare($version, $lower, '<')) {
            return false;
        }

        return match (true) {
            isset($range['lessThan']) => version_compare($version, $range['lessThan'], '<'),
            isset($range['lessThanOrEqual']) => version_compare($version, $range['lessThanOrEqual'], '<='),
            default => $wildcard || $lower === $version,
        };
    }

    private function advisoryId(mixed $references): ?string
    {
        foreach (is_array($references) ? $references : [] as $reference) {
            $url = data_get($reference, 'url');
            if (is_string($url) && preg_match('~^https://github\.com/php/php-src/security/advisories/(GHSA(?:-[\da-z]{4}){3})/?$~D', $url, $matches)) {
                return $matches[1];
            }
        }

        return null;
    }

    /** @return array{cvss: ?float, severity: ?string} */
    private function risk(mixed $metrics): array
    {
        foreach (is_array($metrics) ? $metrics : [] as $metric) {
            foreach (['cvssV4_0', 'cvssV3_1', 'cvssV3_0'] as $type) {
                $score = Cvss::number(data_get($metric, $type . '.baseScore'));
                $severity = data_get($metric, $type . '.baseSeverity');
                if ($score !== null) {
                    return ['cvss' => $score, 'severity' => is_string($severity) ? $severity : null];
                }
            }
        }

        return ['cvss' => null, 'severity' => null];
    }

    /** @return array<string, string> */
    private function fixes(string $version): array
    {
        $branch = substr($version, 0, (int) strrpos($version, '.'));
        $html = $this->request()->accept('text/html')->get('https://www.php.net/ChangeLog-' . PHP_MAJOR_VERSION . '.php')
            ->throwUnlessStatus(200)->body();
        $sections = preg_split('~<h3>Version (\d+\.\d+\.\d+)</h3>~i', $html, flags: PREG_SPLIT_DELIM_CAPTURE);
        if (! $sections || ! preg_match('/\bGHSA(?:-[\da-z]{4}){3}\b/', $html)) {
            throw new RuntimeException('Invalid PHP changelog.');
        }
        $found = false;
        $fixes = [];
        for ($i = 1; $i < count($sections); $i += 2) {
            $fix = $sections[$i];
            if (! str_starts_with($fix, $branch . '.')) {
                continue;
            }
            $found = true;
            if (version_compare($fix, $version, '>')) {
                $section = $sections[$i + 1];
                // Only PHP issues. The changelog also mentions CVEs of bundled third-party libraries.
                preg_match_all('~<li>[^<]*<a href="https://github\.com/php/php-src/issues/\d+">[^\r\n]*?\((CVE-\d{4}-\d+)\)</li>~', $section, $issues);
                foreach ($issues[1] as $cve) {
                    $fixes[$cve] = $fix;
                }
                preg_match_all('/\bGHSA(?:-[\da-z]{4}){3}\b/', $section, $matches);
                foreach ($matches[0] as $id) {
                    $fixes[$id] = $fix;
                }
            }
        }
        if (! $found) {
            throw new RuntimeException('Missing PHP release branch.');
        }

        return $fixes;
    }

    /** @return array{cvss: ?float, severity: ?string}|null */
    private function bulletin(string $id): ?array
    {
        try {
            if (str_starts_with($id, 'CVE-')) {
                $record = $this->request()->acceptJson()->timeout(2)
                    ->get('https://vulnerability.circl.lu/api/vulnerability/' . $id)->throwUnlessStatus(200)->json();
                if (data_get($record, 'cveMetadata.cveId') === $id) {
                    if (data_get($record, 'cveMetadata.state') === 'REJECTED') {
                        return null;
                    }

                    return $this->risk(data_get($record, 'containers.cna.metrics'));
                }

                return ['cvss' => null, 'severity' => null];
            }

            $url = 'https://github.com/php/php-src/security/advisories/' . $id;
            $response = $this->request()->accept('text/html')->timeout(2)->get($url);
            $page = $response->ok() ? AdvisoryPage::parse($response->body(), $url) : null;
        } catch (Exception) {
            // The product feed or release notes already established the finding.
            $page = null;
        }

        return $page?->withdrawn ? null : ['cvss' => $page?->score, 'severity' => $page?->severity];
    }
}

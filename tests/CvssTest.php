<?php

namespace Dissnik\FilamentHealth\Tests;

use Dissnik\FilamentHealth\Checks\DependencyReports;
use Dissnik\FilamentHealth\Checks\DependencySecurityCheck;
use Dissnik\FilamentHealth\Checks\PhpRuntimeSecurityCheck;
use Dissnik\FilamentHealth\Support\HealthCard;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use Spatie\Health\Checks\Result;
use Spatie\Health\ResultStores\StoredCheckResults\StoredCheckResult;

class CvssTest extends TestCase
{
    private const GHSA = 'GHSA-gf66-crvh-w4mc';

    private const LINK = 'https://github.com/nette/php-generator/security/advisories/' . self::GHSA;

    protected function setUp(): void
    {
        parent::setUp();
        Http::preventStrayRequests();
        config(['cache.default' => 'array']);
    }

    /** @param list<string> $links */
    private function composerCheck(array $links): DependencySecurityCheck
    {
        $reports = $this->createStub(DependencyReports::class);
        $reports->method('composer')->willReturn(['advisories' => ['nette/php-generator' => array_map(static fn (string $link): array => [
            'title' => 'Generator advisory', 'link' => $link, 'severity' => 'high', 'advisoryId' => 'PKSA-x6zg-wxpr-hcw1',
        ], $links)]]);
        $reports->method('versions')->willReturn(['nette/php-generator' => 'v4.2.5']);
        app()->instance(DependencyReports::class, $reports);

        return DependencySecurityCheck::new()->name('ComposerSecurity');
    }

    private function card(string $name, Result $result): HealthCard
    {
        return new HealthCard($name, $name, null, [new StoredCheckResult(
            $name,
            notificationMessage: $result->notificationMessage,
            shortSummary: $result->shortSummary,
            status: (string) $result->status->value,
            meta: $result->meta
        )]);
    }

    public function test_repository_advisory_score_reaches_card_details_and_stored_package(): void
    {
        app()->setLocale('ru');
        Http::fake([self::LINK => Http::response($this->bulletin(self::LINK))]);
        $check = $this->composerCheck([self::LINK]);
        $result = $check->run();
        self::assertSame('failed', $result->status->value);
        self::assertStringContainsString('Высокий · CVSS 8.1/10 · nette/php-generator — PKSA-x6zg-wxpr-hcw1', $result->notificationMessage);
        self::assertSame(8.1, data_get($result->meta, 'packages.0.cvss'));
        self::assertSame('Generator advisory', data_get($result->meta, 'packages.0.title'));
        self::assertSame(self::LINK, data_get($result->meta, 'packages.0.url'));
        self::assertSame('v4.2.5', data_get($result->meta, 'packages.0.version'));
        self::assertSame(['Обнаружена 1 уязвимость'], $this->card('ComposerSecurity', $result)->messages);
        self::assertSame($result->meta, $check->run()->meta);
        Http::assertSentCount(1);
    }

    public function test_cache_retains_the_numeric_type_even_when_redis_returns_plain_numbers_as_strings(): void
    {
        $cached = new class
        {
            public mixed $value = null;
        };
        Cache::shouldReceive('get')->twice()->andReturnUsing(static function () use ($cached): mixed {
            return is_numeric($cached->value) ? (string) $cached->value : $cached->value;
        });
        Cache::shouldReceive('put')->once()->andReturnUsing(static function (string $key, mixed $value) use ($cached): bool {
            $cached->value = $value;

            return true;
        });
        $url = 'https://github.com/advisories/' . self::GHSA;
        Http::fake([$url => Http::response($this->bulletin($url))]);
        $check = $this->composerCheck(['https://github.com/advisories/' . self::GHSA]);
        self::assertSame(8.1, data_get($check->run()->meta, 'cvss_max'));
        self::assertSame(8.1, data_get($check->run()->meta, 'cvss_max'));
        Http::assertSentCount(1);
    }

    public function test_unavailable_or_unrelated_scores_never_hide_a_finding(): void
    {
        Http::fakeSequence()
            ->push($this->bulletin('https://github.com/advisories/GHSA-1111-2222-3333'))
            ->push($this->bulletin('https://github.com/advisories/GHSA-abcd-efgh-ijkl', 'Withdrawn'))
            ->pushStatus(429);
        $result = $this->composerCheck([
            'https://example.org/advisories/' . self::GHSA, self::LINK,
            'https://github.com/advisories/GHSA-abcd-efgh-ijkl',
            'https://github.com/advisories/GHSA-aaaa-bbbb-cccc',
            'https://github.com/advisories/GHSA-1111-2222-3333',
        ])->run();

        self::assertSame('failed', $result->status->value);
        self::assertSame(5, $result->meta['finding_count']);
        self::assertStringNotContainsString('CVSS', $result->notificationMessage);
        self::assertArrayNotHasKey('cvss_max', $result->meta);
        Http::assertSentCount(3);
    }

    public function test_github_connection_errors_preserve_the_original_audit(): void
    {
        Http::fake([self::LINK => Http::failedConnection()]);
        $result = $this->composerCheck([self::LINK])->run();
        self::assertSame('failed', $result->status->value);
        self::assertSame(1, $result->meta['finding_count']);
        self::assertSame('PKSA-x6zg-wxpr-hcw1', data_get($result->meta, 'packages.0.advisory'));
        self::assertSame(['1 vulnerability found'], $this->card('ComposerSecurity', $result)->messages);
    }

    public function test_npm_uses_individual_audit_scores_and_only_counts_findings_in_the_preview(): void
    {
        $reports = $this->createStub(DependencyReports::class);
        $reports->method('npmAudit')->willReturn(['auditReportVersion' => 2, 'vulnerabilities' => [
            'lib' => ['severity' => 'moderate', 'via' => [
                ['title' => 'First', 'url' => 'https://github.com/advisories/' . self::GHSA, 'cvss' => ['score' => 6.5]],
                ['title' => 'Second', 'url' => 'https://example.org', 'cvss' => ['score' => 7]],
                ['title' => 'Unknown', 'url' => 'https://example.org', 'cvss' => ['score' => 0, 'vectorString' => null]],
                ['title' => 'Invalid', 'url' => 'https://example.org', 'cvss' => ['score' => 11]],
                'transitive',
            ]],
        ]]);
        $reports->method('versions')->willReturn([]);
        app()->instance(DependencyReports::class, $reports);
        $result = DependencySecurityCheck::new()->npm()->run();

        self::assertSame('warning', $result->status->value);
        self::assertSame(['5 vulnerabilities found'], $this->card('NpmSecurity', $result)->messages);
        self::assertSame('First', data_get($result->meta, 'packages.0.title'));
        self::assertSame('https://github.com/advisories/' . self::GHSA, data_get($result->meta, 'packages.0.url'));
        self::assertSame(6.5, data_get($result->meta, 'packages.0.cvss'));
        self::assertStringContainsString('Medium · CVSS 7.0/10 · lib — Second', $result->notificationMessage);
        self::assertSame(2, substr_count($result->notificationMessage, 'CVSS'));
        Http::assertNothingSent();
    }

    private function bulletin(string $url, string $state = 'Published'): string
    {
        $path = parse_url($url, PHP_URL_PATH);

        return <<<HTML
            <a aria-current="page" href="$path">Advisory</a>
            <span class="Label">$state</span>
            <div class="discussion-sidebar-item js-repository-advisory-details">
                <h3>Severity</h3><span title="Severity: high">High</span>
                <div data-show-dialog-id="cvss-overall-score-id"><button><span class="Button-label">8.1</span></button></div>
            </div>
            HTML;
    }

    private function changes(string $fixed): string
    {
        return '<h3>Version ' . $fixed . '</h3><ul><li>Fixed <a href="https://github.com/php/php-src/security/advisories/' . self::GHSA . '">' . self::GHSA . '</a></li></ul>';
    }

    /** @return array<string,mixed> */
    private function page(string $lower = '0', string $upper = '10.0.0', bool $inclusive = false, bool $linked = true): array
    {
        $cna = [
            'affected' => [['vendor' => 'PHP Group', 'product' => 'PHP', 'versions' => [[
                'status' => 'affected', 'version' => $lower, ($inclusive ? 'lessThanOrEqual' : 'lessThan') => $upper,
            ]]]],
            'metrics' => [['cvssV4_0' => ['baseScore' => 9.3, 'baseSeverity' => 'CRITICAL']]],
            'references' => $linked ? [['url' => 'https://github.com/php/php-src/security/advisories/' . self::GHSA]] : [],
        ];
        $entry = ['cve-2026-1234', [
            'cveMetadata' => ['cveId' => 'CVE-2026-1234', 'state' => 'PUBLISHED'],
            'containers' => ['cna' => $cna],
        ]];

        return ['page' => 1, 'page_size' => 100, 'total_count' => 2, 'results' => ['nvd' => [$entry], 'cvelistv5' => [$entry]]];
    }

    public function test_runtime_reads_all_pages_and_deduplicates_scores_and_aliases(): void
    {
        $page = $this->page();
        $page['page_size'] = 1;
        Http::fake([
            'vulnerability.circl.lu/api/vulnerability/search/PHP%20Group/PHP*' => Http::sequence()
                ->push(array_replace($page, ['results' => ['nvd' => data_get($page, 'results.nvd')]]))
                ->push(array_replace($page, ['page' => 2, 'results' => ['cvelistv5' => data_get($page, 'results.cvelistv5')]])),
            'www.php.net/ChangeLog-8.php' => Http::response($this->changes(PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION . '.999')),
        ]);
        $result = PhpRuntimeSecurityCheck::new()->run();
        self::assertSame('failed', $result->status->value);
        self::assertSame(1, $result->meta['finding_count']);
        self::assertStringContainsString('Critical · CVSS 9.3/10 · CVE-2026-1234', $result->notificationMessage);
        self::assertSame(9.3, data_get($result->meta, 'cvss_max'));
        self::assertStringContainsString('CVSS 9.3/10', $this->card('PhpRuntimeSecurity', $result)->messages[0]);
        Http::assertSentCount(3);
    }

    public function test_runtime_keeps_fixes_without_a_cve_and_uses_their_public_score(): void
    {
        $url = 'https://github.com/php/php-src/security/advisories/' . self::GHSA;
        $version = PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION . '.999';
        $page = $this->page('0', '7.4.0', linked: false);
        Http::fake([
            'vulnerability.circl.lu/*' => Http::response($page),
            'www.php.net/ChangeLog-8.php' => Http::response($this->changes($version)),
            $url => Http::response($this->bulletin($url)),
        ]);

        $result = PhpRuntimeSecurityCheck::new()->run();
        self::assertSame('failed', $result->status->value);
        self::assertSame(1, $result->meta['finding_count']);
        self::assertSame(8.1, data_get($result->meta, 'cvss_max'));
        self::assertStringContainsString(self::GHSA, $result->notificationMessage);
        self::assertStringContainsString($version, $result->notificationMessage);
    }

    public function test_runtime_keeps_cve_only_php_issue_fixes_and_their_public_score(): void
    {
        $url = 'https://github.com/php/php-src/security/advisories/GHSA-mhmq-mmqj-2v39';
        $version = PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION . '.999';
        $issue = '<li>Fixed bug <a href="https://github.com/php/php-src/issues/21468">GH-21468</a> (CVE-2026-12184)</li>';
        Http::fake([
            'vulnerability.circl.lu/*' => Http::response($this->page('0', '7.4.0')),
            'www.php.net/ChangeLog-8.php' => Http::response($this->changes($version) . $issue),
            $url => Http::response($this->bulletin($url)),
        ]);

        $result = PhpRuntimeSecurityCheck::new()->run();
        self::assertSame('failed', $result->status->value);
        self::assertSame(1, $result->meta['finding_count']);
        self::assertSame(8.1, data_get($result->meta, 'cvss_max'));
        self::assertStringContainsString('CVE-2026-12184', $result->notificationMessage);
        self::assertStringContainsString($version, $result->notificationMessage);
    }

    public function test_runtime_finds_new_php_issue_fixes_before_the_product_index_lists_them(): void
    {
        $version = PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION . '.999';
        $issue = '<li>Fixed bug <a href="https://github.com/php/php-src/issues/98765">GH-98765</a> (CVE-2026-98765)</li>';
        Http::fake([
            'vulnerability.circl.lu/api/vulnerability/search/*' => Http::response($this->page('0', '7.4.0')),
            'vulnerability.circl.lu/api/vulnerability/CVE-2026-98765' => Http::response([
                'cveMetadata' => ['cveId' => 'CVE-2026-98765', 'state' => 'PUBLISHED'],
                'containers' => ['cna' => ['metrics' => [['cvssV3_1' => ['baseScore' => 8.3, 'baseSeverity' => 'HIGH']]]]],
            ]),
            'www.php.net/ChangeLog-8.php' => Http::response($this->changes($version) . $issue),
        ]);
        $result = PhpRuntimeSecurityCheck::new()->run();
        self::assertSame('failed', $result->status->value);
        self::assertSame(1, $result->meta['finding_count']);
        self::assertSame(8.3, data_get($result->meta, 'cvss_max'));
        self::assertStringContainsString('CVE-2026-98765', $result->notificationMessage);
    }

    public function test_runtime_retains_the_finding_if_optional_score_lookup_fails(): void
    {
        Http::fake([
            'vulnerability.circl.lu/*' => Http::response($this->page('0', '7.4.0', linked: false)),
            'www.php.net/ChangeLog-8.php' => Http::response($this->changes(PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION . '.999')),
            'github.com/php/php-src/security/advisories/*' => Http::response('', 429),
        ]);
        $result = PhpRuntimeSecurityCheck::new()->run();
        self::assertSame('warning', $result->status->value);
        self::assertSame(1, $result->meta['finding_count']);
        self::assertStringContainsString(self::GHSA, $result->notificationMessage);
        self::assertArrayNotHasKey('cvss_max', $result->meta);
    }

    public function test_runtime_keeps_inclusive_bounds_and_ignores_other_branches_and_fixed_versions(): void
    {
        $branch = PHP_MAJOR_VERSION . '.' . PHP_MINOR_VERSION;
        $current = $branch . '.' . PHP_RELEASE_VERSION;
        Http::fake([
            'vulnerability.circl.lu/*' => Http::sequence()
                ->push($this->page($branch . '.*', $current))
                ->push($this->page($branch . '.x', $current, true))
                ->push($this->page('9.0.0', '9.0.5'))
                ->push($this->page('7.3.x < 7.3.6', '7.3.6')),
            'www.php.net/ChangeLog-8.php' => Http::response($this->changes($current)),
        ]);
        self::assertSame('ok', PhpRuntimeSecurityCheck::new()->run()->status->value);
        self::assertSame('failed', PhpRuntimeSecurityCheck::new()->run()->status->value);
        self::assertSame('ok', PhpRuntimeSecurityCheck::new()->run()->status->value);
        self::assertSame('ok', PhpRuntimeSecurityCheck::new()->run()->status->value);
    }

    public function test_incomplete_runtime_data_cannot_give_a_clean_result(): void
    {
        $page = $this->page();
        Http::fake([
            'vulnerability.circl.lu/*' => Http::sequence()
                ->push(array_replace($page, ['total_count' => 3]))
                ->push($this->page('0', 'unreadable'))
                ->push($this->page()),
            'www.php.net/ChangeLog-8.php' => Http::response('<html>unavailable</html>'),
        ]);
        foreach (range(1, 3) as $attempt) {
            self::assertSame('crashed', PhpRuntimeSecurityCheck::new()->run()->status->value);
        }
    }
}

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

    public function test_runtime_uses_the_php_advisory_score_without_another_request(): void
    {
        Http::fake(['api.github.com/repos/php/php-src/security-advisories*' => Http::response([[
            'ghsa_id' => self::GHSA, 'severity' => 'critical', 'cvss_severities' => ['cvss_v4' => ['score' => 9.3]],
            'vulnerabilities' => [['vulnerable_version_range' => '>= 8.0.0', 'patched_versions' => '10.0.0']],
        ]])]);
        $result = PhpRuntimeSecurityCheck::new()->run();
        self::assertSame('failed', $result->status->value);
        self::assertStringContainsString('Critical · CVSS 9.3/10 · ' . self::GHSA, $result->notificationMessage);
        self::assertSame(9.3, data_get($result->meta, 'cvss_max'));
        self::assertStringContainsString('CVSS 9.3/10', $this->card('PhpRuntimeSecurity', $result)->messages[0]);
        Http::assertSentCount(1);
    }
}

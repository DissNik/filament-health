<?php

namespace Dissnik\FilamentHealth\Tests;

use Dissnik\FilamentHealth\Checks\DependencyFailure;
use Dissnik\FilamentHealth\Checks\DependencyReports;
use Illuminate\Process\FakeProcessResult;
use Illuminate\Process\PendingProcess;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Process;
use Illuminate\Support\Str;
use PHPUnit\Framework\Attributes\DataProvider;
use RuntimeException;
use stdClass;

class ComposerUpdateTest extends TestCase
{
    private const LOCK = '{"packages":[{"name":"vendor/lib","version":"1.0"},{"name":"vendor/other","version":"1.0"}],"packages-dev":[]}';

    private const MANIFEST = <<<'JSON'
        {
            "repositories": {
                "plugin": {"type":"vcs","url":"https://github.com/DissNik/filament-health","only":["dissnik/filament-health"]},
                "other": {"type":"vcs","url":"https://github.com/vendor/lib","canonical":false},
                "packagist.org": false
            },
            "config": {"secure-http":true,"allow-plugins":{},"audit":{"block-insecure":true}},
            "scripts": {"post-update-cmd":"example"}
        }
        JSON;

    private string $site;

    private string $original;

    protected function setUp(): void
    {
        parent::setUp();
        $this->original = base_path();
        $this->site = sys_get_temp_dir() . '/health-' . Str::uuid();
        File::makeDirectory($this->site, 0700);
        app()->setBasePath($this->site);
        File::put(base_path('composer.json'), self::MANIFEST);
        File::put(base_path('composer.lock'), self::LOCK);
        Process::fake();
        Process::preventStrayProcesses();
    }

    protected function tearDown(): void
    {
        app()->setBasePath($this->original);
        File::deleteDirectory($this->site);
        parent::tearDown();
    }

    private function assertClean(string $manifest = self::MANIFEST): void
    {
        self::assertSame($manifest, File::get(base_path('composer.json')));
        self::assertSame(self::LOCK, File::get(base_path('composer.lock')));
        self::assertSame([], File::directories(storage_path('framework/cache/health-updates')));
    }

    private function workspace(): string
    {
        [$directory] = File::directories(storage_path('framework/cache/health-updates'));
        self::assertIsString($directory);

        return $directory;
    }

    private function makeCache(PendingProcess $process): string
    {
        $cache = $process->environment['COMPOSER_CACHE_DIR'];
        self::assertIsString($cache);
        self::assertStringStartsWith($this->workspace() . '/', $cache);
        self::assertDirectoryDoesNotExist($cache);
        File::makeDirectory($cache);

        return $cache;
    }

    public function test_temporary_github_sources_use_git_with_fresh_caches(): void
    {
        $caches = [];
        Process::fake(function (PendingProcess $process) use (&$caches): FakeProcessResult {
            $directory = $this->workspace();
            $expected = json_decode(self::MANIFEST);
            self::assertInstanceOf(stdClass::class, $expected->repositories);
            self::assertInstanceOf(stdClass::class, $expected->repositories->plugin);
            self::assertInstanceOf(stdClass::class, $expected->config);
            $expected->repositories->plugin->{'no-api'} = true;
            self::assertInstanceOf(stdClass::class, $expected->repositories->other);
            $expected->repositories->other->{'no-api'} = true;
            $expected->config->{'use-github-api'} = false;
            $expected->config->{'github-protocols'} = ['https'];
            self::assertEquals($expected, json_decode(File::get($directory . '/composer.json')));
            self::assertSame(self::LOCK, File::get($directory . '/composer.lock'));
            self::assertSame(45, $process->timeout);
            self::assertIsArray($process->command);
            $command = $process->command[2];
            self::assertStringContainsString('--working-dir=' . escapeshellarg($directory), $command);
            self::assertStringContainsString('--no-plugins --no-scripts --no-ansi --no-interaction', $command);
            self::assertStringContainsString('update --no-install --no-audit --no-progress', $command);
            self::assertStringNotContainsString('--no-cache', $command);
            self::assertSame($directory . '/composer.json', $process->environment['COMPOSER']);
            $cache = $this->makeCache($process);
            self::assertNotContains($cache, $caches);
            foreach (['VCS', 'REPO', 'FILES'] as $type) {
                self::assertSame($cache . '/' . strtolower($type), $process->environment['COMPOSER_CACHE_' . $type . '_DIR']);
            }
            File::put($cache . '/sentinel', 'temporary');
            $caches[] = $cache;
            if (count($caches) === 1) {
                return Process::result(errorOutput: 'found vendor/lib[1.0] but these were not loaded, because they are affected by security advisories', exitCode: 2);
            }
            File::put($directory . '/composer.lock', str_replace('"vendor/other","version":"1.0"', '"vendor/other","version":"1.1"', self::LOCK));

            return Process::result();
        });

        $report = app(DependencyReports::class)->composerUpdates();
        self::assertSame([['name' => 'vendor/lib', 'version' => '1.0']], $report['blocked']);
        self::assertSame([['name' => 'vendor/other', 'version' => '1.0', 'latest' => '1.1']], $report['locked']);
        $this->assertClean();
        app(DependencyReports::class)->composerUpdates();
        self::assertCount(3, $caches);
        $this->assertClean();
    }

    /** @return array<string,array{string}> */
    public static function staleWarnings(): array
    {
        return [
            'mirror' => ['Failed to update example, package information from this repository may be outdated'],
            'metadata' => ['example could not be fully loaded, package information was loaded from the local cache and may be out of date'],
        ];
    }

    #[DataProvider('staleWarnings')]
    public function test_stale_results_are_rejected_even_on_success(string $warning): void
    {
        File::put(base_path('composer.json'), $manifest = '{"repositories":[{"type":"vcs","url":"https://github.com/dissnik/filament-health.git"}]}');
        Process::fake(function (PendingProcess $process) use ($warning): FakeProcessResult {
            $json = File::get($this->workspace() . '/composer.json');
            self::assertTrue(data_get(json_decode($json), 'repositories.0.no-api'));
            $this->makeCache($process);

            return Process::result(errorOutput: $warning);
        });

        try {
            app(DependencyReports::class)->composerUpdates();
            self::fail('Stale metadata was accepted.');
        } catch (DependencyFailure $failure) {
            self::assertSame('stale_metadata', $failure->getMessage());
        } finally {
            $this->assertClean($manifest);
        }
    }

    public function test_process_exception_cleans_up_cache_and_propagates(): void
    {
        Process::fake(function (PendingProcess $process): never {
            $this->makeCache($process);

            throw new RuntimeException('aborted');
        });

        $this->expectException(RuntimeException::class);

        try {
            app(DependencyReports::class)->composerUpdates();
        } finally {
            $this->assertClean();
        }
    }

    public function test_locked_audit_and_update_disable_the_api_even_for_explicit_github_repositories(): void
    {
        $manifest = '{"repositories":[{"type":"github","url":"https://github.com/vendor/lib"},{"type":"vcs","url":"https://example.com/vendor/lib"}],"config":{"use-github-api":true}}';
        File::put(base_path('composer.json'), $manifest);
        Process::fake(function (PendingProcess $process): FakeProcessResult {
            self::assertIsArray($process->command);
            $path = $this->workspace() . '/composer.json';
            self::assertSame($path, $process->environment['COMPOSER']);
            $copy = json_decode(File::get($path));
            self::assertFalse(data_get($copy, 'config.use-github-api'));
            self::assertTrue(data_get($copy, 'repositories.0.no-api'));
            self::assertNull(data_get($copy, 'repositories.1.no-api'));
            if (str_contains($process->command[2], 'audit --locked')) {
                return Process::result('{"advisories":{}}');
            }

            return Process::result();
        });

        $reports = app(DependencyReports::class);
        self::assertSame(['locked' => [], 'blocked' => []], $reports->composerUpdates());
        self::assertSame(['advisories' => []], $reports->composer());
        $this->assertClean($manifest);
    }

    public function test_composer_rejects_an_explicit_api_repository_before_running_a_command(): void
    {
        File::put(base_path('composer.json'), '{"repositories":[{"type":"composer","url":"https://API.GITHUB.com/example"}]}');

        try {
            app(DependencyReports::class)->composerUpdates();
            self::fail('Explicit API source was accepted.');
        } catch (DependencyFailure $failure) {
            self::assertSame('invalid_manifest', $failure->getMessage());
        }
        Process::assertNothingRan();
    }

    public function test_npm_rejects_explicit_api_sources_before_running_a_command(): void
    {
        File::put(base_path('package.json'), '{"dependencies":{"lib":"https://api.github.com/unsupported"}}');
        File::put(base_path('package-lock.json'), '{"packages":{}}');

        try {
            app(DependencyReports::class)->npmUpdates();
            self::fail('Explicit API source was accepted.');
        } catch (DependencyFailure $failure) {
            self::assertSame('invalid_manifest', $failure->getMessage());
        }
        Process::assertNothingRan();
    }

    public function test_npm_uses_only_the_registry_and_skips_install_scripts(): void
    {
        File::put(base_path('.npmrc'), '@example:registry=https://api.github.com');
        File::put(base_path('package.json'), '{}');
        File::put(base_path('package-lock.json'), '{"packages":{}}');
        Process::fake(function (PendingProcess $process): FakeProcessResult {
            self::assertIsArray($process->command);
            self::assertSame($this->workspace(), $process->path);
            self::assertFileDoesNotExist($this->workspace() . '/.npmrc');
            self::assertStringContainsString('--registry=https://registry.npmjs.org', $process->command[2]);
            self::assertStringContainsString('--ignore-scripts', $process->command[2]);
            self::assertStringContainsString('--package-lock-only', $process->command[2]);
            self::assertSame('/dev/null', $process->environment['npm_config_userconfig']);
            self::assertStringNotContainsString('api.github.com', $process->command[2]);

            return Process::result('{"vulnerabilities":{}}');
        });
        $reports = app(DependencyReports::class);
        $reports->npmAudit();
        $reports->npmUpdates();
        $this->assertClean();
    }
}

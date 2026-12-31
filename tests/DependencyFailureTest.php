<?php

namespace Dissnik\FilamentHealth\Tests;

use Dissnik\FilamentHealth\Checks\ComposerUpdatesCheck;
use Dissnik\FilamentHealth\Checks\DependencyReports;
use Dissnik\FilamentHealth\Checks\DependencySecurityCheck;
use Dissnik\FilamentHealth\Checks\NpmUpdatesCheck;
use Illuminate\Process\PendingProcess;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Process;
use Illuminate\Support\Str;
use Monolog\Handler\TestHandler;
use Monolog\Level;
use Monolog\Logger;
use PHPUnit\Framework\Attributes\DataProvider;
use RuntimeException;
use Symfony\Component\Process\Exception\ProcessSignaledException;
use Symfony\Component\Process\Exception\ProcessTimedOutException;
use Symfony\Component\Process\Process as SymfonyProcess;

class DependencyFailureTest extends TestCase
{
    private TestHandler $log;

    private string $site;

    private string $original;

    protected function setUp(): void
    {
        parent::setUp();
        $this->original = base_path();
        $this->site = sys_get_temp_dir() . '/health-' . Str::uuid();
        File::makeDirectory($this->site, 0700);
        app()->setBasePath($this->site);
        File::put(base_path('package.json'), '{}');
        File::put(base_path('package-lock.json'), '{"packages":{}}');
        $this->log = new TestHandler;
        Log::shouldReceive('channel')->with('single')->andReturn(new Logger('test', [$this->log]));
    }

    protected function tearDown(): void
    {
        app()->setBasePath($this->original);
        File::deleteDirectory($this->site);
        parent::tearDown();
    }

    /** @param array<string, string|int|float> $context */
    private function assertWarning(array $context, string $message = 'Dependency health check failed.'): void
    {
        $records = $this->log->getRecords();
        self::assertCount(1, $records);
        self::assertSame(Level::Warning, $records[0]->level);
        self::assertSame($message, $records[0]->message);
        self::assertSame($context, $records[0]->context);
    }

    public function test_npm_timeout_logs_only_the_check_and_actual_timeout(): void
    {
        Process::fake(static function (): never {
            $process = new SymfonyProcess(['/private/npm', '--token=secret'], timeout: 12.5);

            throw new ProcessTimedOutException($process, ProcessTimedOutException::TYPE_GENERAL);
        });

        $result = DependencySecurityCheck::new()->npm()->name('/private/secret')->run();

        self::assertSame('crashed', $result->status->value);
        self::assertSame([], $result->meta);
        self::assertSame(__('filament-spatie-health::checks.audit_failed'), $result->notificationMessage);
        $this->assertWarning(['check' => 'NpmSecurity', 'reason' => 'timeout', 'timeout_seconds' => 12.5]);
    }

    public function test_a_signal_is_distinct_from_a_timeout(): void
    {
        $process = $this->createStub(SymfonyProcess::class);
        $process->method('getTermSignal')->willReturn(9);
        $process->method('getExitCode')->willReturn(137);
        Process::fake(fn () => throw new ProcessSignaledException($process));

        self::assertSame('crashed', DependencySecurityCheck::new()->npm()->run()->status->value);
        $this->assertWarning(['check' => 'NpmSecurity', 'reason' => 'signal', 'signal' => 9, 'exit_code' => 137]);
    }

    /** @return array<string, array{string, int, string}> */
    public static function auditFailures(): array
    {
        return [
            'unexpected exit' => ['private output', 42, 'process_failed'],
            'broken JSON' => ['{secret', 0, 'invalid_json'],
            'reported error' => ['{"error":"secret"}', 1, 'invalid_report'],
            'invalid schema' => ['{"auditReportVersion":2,"vulnerabilities":{"secret":{}}}', 0, 'invalid_report'],
            'exit without findings' => ['{"auditReportVersion":2,"vulnerabilities":{}}', 1, 'no_findings_on_error'],
        ];
    }

    #[DataProvider('auditFailures')]
    public function test_invalid_audit_results_crash_without_logging_output(string $output, int $code, string $reason): void
    {
        Process::fake(fn () => Process::result($output, '/private/secret vendor/package', $code));

        self::assertSame('crashed', DependencySecurityCheck::new()->npm()->run()->status->value);
        $this->assertWarning(['check' => 'NpmSecurity', 'reason' => $reason, ...($code ? ['exit_code' => $code] : [])]);
    }

    /** @return array<string, array{int, string, string}> */
    public static function composerExits(): array
    {
        return [
            'general failure' => [7, 'secret', 'crashed'],
            'unrecognized conflict' => [2, 'private dependency list', 'crashed'],
            'security block' => [2, 'found vendor/test[1.0] but these were not loaded, because they are affected by security advisories', 'warning'],
        ];
    }

    #[DataProvider('composerExits')]
    public function test_composer_resolution_keeps_real_failures_separate_from_security_blocks(int $code, string $error, string $status): void
    {
        $root = sys_get_temp_dir() . '/health-' . Str::uuid();
        File::makeDirectory($root, 0700);
        $original = base_path();

        try {
            app()->setBasePath($root);
            File::put(base_path('composer.json'), '{}');
            File::put(base_path('composer.lock'), '{"packages":[{"name":"vendor/test","version":"1.0"}],"packages-dev":[]}');
            Process::fake(fn () => Process::result('secret', $error, $code));

            $result = ComposerUpdatesCheck::new()->run();

            self::assertSame($status, $result->status->value);
            self::assertSame([], File::directories(storage_path('framework/cache/health-updates')));
            if ($status === 'crashed') {
                self::assertSame([], $result->meta);
                $this->assertWarning(['check' => 'ComposerUpdates', 'reason' => 'process_failed', 'exit_code' => $code]);
            } else {
                self::assertSame([], $this->log->getRecords());
            }
        } finally {
            app()->setBasePath($original);
            File::deleteDirectory($root);
        }
    }

    public function test_unexpected_composer_exception_is_redacted(): void
    {
        $reports = $this->createStub(DependencyReports::class);
        $reports->method('composer')->willThrowException(new RuntimeException('/private/token --secret', 42));
        app()->instance(DependencyReports::class, $reports);

        self::assertSame('crashed', DependencySecurityCheck::new()->run()->status->value);
        $this->assertWarning(['check' => 'ComposerSecurity', 'reason' => 'unexpected_error']);
    }

    public function test_npm_updates_never_reports_the_raw_exception(): void
    {
        $reports = $this->createStub(DependencyReports::class);
        $reports->method('npmUpdates')->willThrowException(new RuntimeException('/private/token --secret'));
        app()->instance(DependencyReports::class, $reports);

        self::assertSame('crashed', NpmUpdatesCheck::new()->run()->status->value);
        $this->assertWarning(['check' => 'NpmUpdates', 'reason' => 'unexpected_error']);
    }

    public function test_findings_survive_a_redacted_version_lookup_failure(): void
    {
        $reports = $this->createStub(DependencyReports::class);
        $reports->method('npmAudit')->willReturn(['auditReportVersion' => 2, 'vulnerabilities' => ['test' => ['via' => ['dependency'], 'severity' => 'high']]]);
        $reports->method('versions')->willThrowException(new RuntimeException('/private/secret'));
        app()->instance(DependencyReports::class, $reports);

        self::assertSame('failed', DependencySecurityCheck::new()->npm()->run()->status->value);
        $this->assertWarning(['check' => 'NpmSecurity', 'reason' => 'unexpected_error'], 'Dependency versions unavailable.');
    }

    public function test_production_replaces_the_shell_and_accepts_audit_findings_with_exit_one(): void
    {
        app()->instance('env', 'production');
        $report = ['auditReportVersion' => 2, 'vulnerabilities' => ['test' => ['via' => ['dependency']]]];
        Process::fake(fn () => Process::result(json_encode($report, JSON_THROW_ON_ERROR), exitCode: 1));

        self::assertSame($report, app(DependencyReports::class)->npmAudit());
        self::assertSame([], $this->log->getRecords());
        Process::assertRan(fn (PendingProcess $process): bool => $process->timeout === 45
            && is_array($process->command)
            && $process->command[0] === '/bin/sh'
            && str_starts_with($process->command[2], 'exec npm audit '));
    }
}

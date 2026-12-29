<?php

namespace Dissnik\FilamentHealth\Tests;

use Dissnik\FilamentHealth\Checks\DependencyReports;
use Dissnik\FilamentHealth\FilamentHealthPlugin;
use Dissnik\FilamentHealth\History\HistoryStore;
use Dissnik\FilamentHealth\Pages\HealthCheckResults;
use Filament\FilamentManager;
use Filament\Panel;
use Illuminate\Database\Migrations\Migration;
use Spatie\Health\Checks\Checks\DatabaseCheck;
use Spatie\Health\Checks\Result;
use Spatie\Health\Enums\Status;
use Spatie\Health\ResultStores\InMemoryHealthResultStore;
use Symfony\Component\HttpKernel\Exception\HttpException;

class HealthJournalTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        $migration = require dirname(__DIR__) . '/database/migrations/2026_12_29_000001_create_health_check_changes.php';
        self::assertInstanceOf(Migration::class, $migration);
        self::assertTrue(method_exists($migration, 'up'));
        $migration->up();
        config(['health.result_stores' => [InMemoryHealthResultStore::class, HistoryStore::class]]);
        $panel = Panel::make()->id('test')->plugin(FilamentHealthPlugin::make());
        app(FilamentManager::class)->setCurrentPanel($panel);
    }

    public function test_changes_survive_an_incomplete_audit_without_copying_messages_or_guessing_updated_versions(): void
    {
        $versions = $this->createMock(DependencyReports::class);
        $versions->expects(self::once())->method('versions')->with(false)->willReturn(['demo/pdf' => '2.4.2']);
        app()->instance(DependencyReports::class, $versions);
        $store = new HistoryStore;
        $check = DatabaseCheck::new()->name('ComposerSecurity');
        $finding = Result::make()->check($check)->failed('private error')->meta([
            'finding_count' => 1, 'packages' => [['name' => 'demo/pdf', 'version' => '2.4.0', 'advisory' => 'CVE-2026-1234', 'severity' => 'high', 'message' => 'private']],
        ]);
        $start = now()->getTimestamp();
        $store->save(collect([$finding]));
        $store->save(collect([$finding]));
        $this->travel(2)->days();
        $store->save(collect([(new Result(Status::crashed()))->check($check)]));
        $store->save(collect([(new Result(Status::skipped()))->check($check)]));
        $store->save(collect([Result::make()->check($check)->ok()->meta(['finding_count' => 0, 'packages' => []])]));
        self::assertSame(4, HistoryStore::changes()->count());
        $raw = HistoryStore::changes()->orderByDesc('id')->value('payload');
        self::assertIsString($raw);
        self::assertStringNotContainsString('private', $raw);
        $data = json_decode($raw, true);
        self::assertIsArray($data);
        self::assertIsArray($data['before']);
        self::assertSame(1, $data['before']['count']);
        self::assertSame($start, $data['since']);
        self::assertTrue($data['interrupted']);
        $page = new class extends HealthCheckResults
        {
            /** @return array<string,mixed> */
            public function journalData(): array
            {
                return $this->getViewData() + ['historyPage' => $this->historyPage, 'historyCheck' => $this->historyCheck];
            }
        };
        $page->showHistory = true;
        app()->setLocale('ru');
        $html = view('filament-spatie-health::pages.health-journal', $page->journalData())->render();
        self::assertStringContainsString('demo/pdf', $html);
        self::assertStringContainsString('2.4.0 → 2.4.2', $html);
        self::assertStringContainsString('CVE-2026-1234', $html);
        self::assertStringNotContainsString('private', $html);
        FilamentHealthPlugin::get()->authorize(false);
        $this->expectException(HttpException::class);
        $page->journalData();
    }

    public function test_healthy_baselines_do_not_flood_the_timeline_and_other_environments_are_isolated(): void
    {
        $store = new HistoryStore;
        $check = DatabaseCheck::new()->name('UsedDiskSpace');
        $store->save(collect([Result::make()->check($check)->ok()->meta(['disk_space_used_percentage' => 62])]));
        $store->save(collect([Result::make()->check($check)->ok()->meta(['disk_space_used_percentage' => 64])]));
        self::assertSame(0, HistoryStore::changes()->count());
        self::assertSame(1, HistoryStore::query()->count());
        $store->save(collect([Result::make()->check($check)->warning()->meta(['disk_space_used_percentage' => 94])]));
        $store->save(collect([Result::make()->check($check)->ok()->meta(['disk_space_used_percentage' => 48])]));
        self::assertSame(2, HistoryStore::changes()->count());
        app()->detectEnvironment(fn () => 'staging');
        self::assertSame(0, HistoryStore::changes()->count());
    }
}

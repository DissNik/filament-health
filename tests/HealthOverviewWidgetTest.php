<?php

namespace Dissnik\FilamentHealth\Tests;

use BladeUI\Heroicons\BladeHeroiconsServiceProvider;
use BladeUI\Icons\BladeIconsServiceProvider;
use Dissnik\FilamentHealth\FilamentHealthPlugin;
use Dissnik\FilamentHealth\Pages\HealthCheckResults;
use Dissnik\FilamentHealth\Widgets\HealthOverviewWidget;
use Filament\Actions\ActionsServiceProvider;
use Filament\Facades\Filament;
use Filament\Panel;
use Filament\Schemas\SchemasServiceProvider;
use Filament\Support\SupportServiceProvider;
use Filament\Widgets\WidgetsServiceProvider;
use Illuminate\Contracts\Console\Kernel;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Livewire\Livewire;
use PHPUnit\Framework\Attributes\DataProvider;
use Spatie\Health\Commands\RunHealthChecksCommand;
use Spatie\Health\Models\HealthCheckResultHistoryItem;
use Spatie\Health\ResultStores\EloquentHealthResultStore;
use Spatie\Health\ResultStores\ResultStore;
use Spatie\Health\ResultStores\StoredCheckResults\StoredCheckResult;
use Spatie\Health\ResultStores\StoredCheckResults\StoredCheckResults;

class OperationsHealthPage extends HealthCheckResults {}

class DemoHistoryItem extends HealthCheckResultHistoryItem
{
    protected $table = 'custom_health_history';

    protected $primaryKey = 'history_key';
}

class HealthOverviewWidgetTest extends TestCase
{
    protected function getPackageProviders($app): array
    {
        return [
            ...parent::getPackageProviders($app),
            BladeIconsServiceProvider::class,
            BladeHeroiconsServiceProvider::class,
            SupportServiceProvider::class,
            ActionsServiceProvider::class,
            SchemasServiceProvider::class,
            WidgetsServiceProvider::class,
        ];
    }

    protected function setUp(): void
    {
        parent::setUp();
        config()->set('app.key', str_repeat('x', 32));

        $plugin = FilamentHealthPlugin::make()->dashboardWidget()->usingPage(OperationsHealthPage::class);
        $panel = Panel::make()->id('operations')->plugin($plugin);
        Filament::setCurrentPanel($panel);
        Route::name('filament.operations.')->prefix('operations')->group(fn () => OperationsHealthPage::registerRoutes($panel));
        Route::getRoutes()->refreshNameLookups();
    }

    private function storeResults(?StoredCheckResults $results): void
    {
        $store = $this->createMock(ResultStore::class);
        $store->expects(self::never())->method('save');
        $store->method('latestResults')->willReturn($results);
        app()->instance(ResultStore::class, $store);
    }

    private function useCustomHistoryStore(): void
    {
        config()->set('health.result_stores', [EloquentHealthResultStore::class => ['model' => DemoHistoryItem::class]]);
        $migration = require dirname(__DIR__) . '/vendor/spatie/laravel-health/database/migrations/create_health_tables.php.stub';
        self::assertIsObject($migration);
        self::assertTrue(is_callable([$migration, 'up']));
        $migration->up();
        Schema::table('custom_health_history', fn (Blueprint $table) => $table->renameColumn('id', 'history_key'));
    }

    public function test_widget_links_to_matching_results_and_the_filter_can_be_cleared(): void
    {
        $results = new StoredCheckResults(now()->subMinutes(3));
        foreach (['Disk' => 'warning', 'Redis' => 'failed', 'DB' => 'failed', 'Queue' => 'crashed', 'Backups' => 'skipped', 'Cache' => 'ok'] as $label => $status) {
            $results->addCheck(new StoredCheckResult($label, $label, status: $status));
        }
        $this->storeResults($results);

        Livewire::test(HealthOverviewWidget::class)
            ->assertSee('Latest run')->assertSee('1 passing')->assertDontSee('health-run-bars')
            ->assertSee('Needs attention (5)')->assertSee('All checks (6)')
            ->assertSee('2 failed')->assertSee('1 warning')->assertSee('1 crashed')->assertSee('1 skipped')
            ->assertSee('3 minutes ago')
            ->assertSee(OperationsHealthPage::getUrl(['needsAttention' => 1]));

        Livewire::withQueryParams(['needsAttention' => '1'])->test(OperationsHealthPage::class)
            ->assertSet('needsAttention', true)
            ->assertSee('Disk')->assertSee('Redis')->assertSee('Queue')->assertSee('Backups')->assertDontSeeText('Cache')
            ->set('needsAttention', false)->assertSeeText('Cache');
    }

    public function test_the_deployment_and_check_dates_each_have_a_decorative_icon(): void
    {
        $this->storeResults(new StoredCheckResults(now()));

        $html = Livewire::test(OperationsHealthPage::class)->html();
        $dates = Str::between($html, '<dl class="health-dates">', '</dl>');
        self::assertSame(2, substr_count($dates, 'health-date-icon'));
        self::assertSame(2, substr_count($dates, 'aria-hidden="true"'));
        self::assertStringContainsString(__('filament-spatie-health::health.deployed_at'), $dates);
        self::assertStringContainsString(__('filament-spatie-health::health.checked_at'), $dates);
    }

    public function test_saved_audit_shows_scores_only_in_the_details(): void
    {
        app()->setLocale('ru');
        $results = new StoredCheckResults;
        $results->addCheck(new StoredCheckResult(
            'ComposerSecurity',
            notificationMessage: 'Высокий · CVSS 8.1/10 · nette/php-generator',
            status: 'failed',
            meta: ['finding_count' => 2, 'cvss_max' => 8.1]
        ));
        $this->storeResults($results);

        Livewire::test(HealthOverviewWidget::class)->assertSee('Обнаружено 2 уязвимости')->assertDontSee('Макс. CVSS');
        Livewire::test(OperationsHealthPage::class)->assertSee('Обнаружено 2 уязвимости')->assertDontSee('Макс. CVSS')
            ->assertSee('Высокий · CVSS 8.1/10 · nette/php-generator');
    }

    public function test_saved_package_details_keep_each_advisory_and_version_pair_together(): void
    {
        app()->setLocale('ru');
        FilamentHealthPlugin::get()->group('Пакеты Composer', 'heroicon-o-cube', ['ComposerSecurity', 'ComposerUpdates']);
        $results = new StoredCheckResults(now());
        $results->addCheck(new StoredCheckResult(
            'ComposerSecurity',
            'Уязвимости Composer',
            notificationMessage: "Высокий · CVSS 8.1/10 · nette/php-generator — PKSA-first — Generator — unsafe input — https://github.com/advisories/GHSA-test\n"
                . "Средний · openspout/openspout — PKSA-second — First reader issue — https://example.org/second\n"
                . 'Средний · CVSS 5.3/10 · openspout/openspout — PKSA-third — Second reader issue — https://example.org/third',
            status: 'failed',
            meta: ['finding_count' => 3, 'cvss_max' => 8.1, 'packages' => [
                ['name' => 'nette/php-generator', 'version' => 'v4.2.6', 'advisory' => 'PKSA-first', 'severity' => 'high', 'cvss' => 8.1],
                ['name' => 'openspout/openspout', 'advisory' => 'PKSA-second', 'severity' => 'moderate'],
                ['name' => 'openspout/openspout', 'advisory' => 'PKSA-third', 'severity' => 'medium', 'cvss' => 5.3],
            ]]
        ));
        $results->addCheck(new StoredCheckResult(
            'ComposerUpdates',
            'Обновления Composer',
            status: 'warning',
            meta: ['package_count' => 1, 'packages' => [
                ['name' => 'demo/blocked', 'version' => '1.0', 'blocked' => true],
                ['name' => 'nette/php-generator', 'version' => 'v4.2.6', 'latest' => 'v4.2.7'],
            ]]
        ));
        $this->storeResults($results);

        $page = Livewire::test(OperationsHealthPage::class);
        $page->assertSeeInOrder(['Уязвимости Composer', 'Критично: 3', 'nette/php-generator', 'v4.2.6', 'Высокий', 'CVSS 8.1/10', 'PKSA-first', 'Generator — unsafe input',
            'PKSA-second', 'First reader issue', 'CVSS 5.3/10', 'PKSA-third', 'Second reader issue',
            'Обновления Composer', 'Предупреждений: 2', 'demo/blocked', 'нет совместимой версии', 'nette/php-generator', 'v4.2.6', 'v4.2.7'])
            ->assertSee('href="https://example.org/second"', false)
            ->assertDontSeeText('https://example.org/second');
        self::assertSame(5, substr_count($page->html(), 'class="health-package-row"'));
        self::assertSame(2, substr_count($page->html(), 'CVSS '));
    }

    public function test_npm_details_escape_titles_and_handle_transitive_findings_without_links(): void
    {
        $results = new StoredCheckResults(now());
        $results->addCheck(new StoredCheckResult('NpmSecurity', status: 'warning', meta: ['finding_count' => 2, 'packages' => [
            ['name' => '@scope/library', 'title' => '<em>Advisory</em>', 'url' => 'javascript:alert(1)', 'severity' => 'moderate'],
            ['name' => 'other', 'severity' => 'low', 'via' => 'transitive'],
        ]]));
        $this->storeResults($results);

        Livewire::test(OperationsHealthPage::class)->assertSeeInOrder(['@scope/library', 'Medium', '<em>Advisory</em>', 'other', 'Low', 'transitive'])
            ->assertDontSee('javascript:', false)->assertDontSee('<em>Advisory</em>', false)->assertDontSee('CVSS');
    }

    public function test_saved_npm_details_link_the_advisory_and_show_available_versions(): void
    {
        $results = new StoredCheckResults(now());
        $results->addCheck(new StoredCheckResult(
            'NpmSecurity',
            notificationMessage: 'High · lib — Advisory title — https://github.com/advisories/GHSA-test',
            status: 'failed',
            meta: ['finding_count' => 1, 'packages' => [
                ['name' => 'lib', 'advisory' => 'GHSA-test', 'severity' => 'high'],
            ]]
        ));
        $results->addCheck(new StoredCheckResult('NpmUpdates', status: 'warning', meta: ['version_count' => 1, 'packages' => [
            ['name' => 'lib', 'version' => '1.0', 'latest' => '1.1'],
        ]]));
        $this->storeResults($results);

        Livewire::test(OperationsHealthPage::class)->assertSee('href="https://github.com/advisories/GHSA-test"', false)
            ->assertSeeInOrder(['GHSA-test', 'Advisory title', '1 maintenance', 'lib', '1.0', '1.1']);
    }

    public function test_incomplete_package_lists_keep_the_full_original_message(): void
    {
        $results = new StoredCheckResults(now());
        $results->addCheck(new StoredCheckResult(
            'ComposerSecurity',
            notificationMessage: "First\nSecond",
            status: 'failed',
            meta: ['finding_count' => 2, 'packages' => [['name' => 'demo/only-one']]]
        ));
        $this->storeResults($results);

        Livewire::test(OperationsHealthPage::class)->assertSee("First\nSecond")->assertDontSee('health-package-row');
    }

    public function test_grouped_cards_share_one_outcome_with_the_dashboard_and_keep_all_details(): void
    {
        app()->setLocale('ru');
        config()->set('health.treat_skipped_as_failure', false);
        FilamentHealthPlugin::get()
            ->group('Dependencies', 'heroicon-o-cube', ['Audit', 'Upgrade'])
            ->group('Services', 'heroicon-o-server', ['Network', 'Cache'])
            ->group('Runtime', 'heroicon-o-cpu-chip', ['Runtime', 'SkippedProbe']);
        $results = new StoredCheckResults;
        $results->addCheck(new StoredCheckResult('Upgrade', notificationMessage: 'v1 → v2', status: 'warning', meta: ['maintenance' => true]));
        $results->addCheck(new StoredCheckResult('Network', notificationMessage: 'Timeout', status: 'crashed'));
        $results->addCheck(new StoredCheckResult('Cache', notificationMessage: 'Unavailable', status: 'failed'));
        $results->addCheck(new StoredCheckResult('Audit', notificationMessage: 'No issues', status: 'ok'));
        $results->addCheck(new StoredCheckResult('Runtime', notificationMessage: 'Old', status: 'warning'));
        $results->addCheck(new StoredCheckResult('SkippedProbe', notificationMessage: 'No response', status: 'crashed'));
        $this->storeResults($results);

        Livewire::test(HealthOverviewWidget::class)
            ->assertSee('Все (3)')->assertSee('С замечаниями (2)')->assertSee('Обслуживание: 1')
            ->assertSee('Критично: 1')->assertSee('Сбоев проверок: 1')->assertDontSee('Dependencies');
        $page = Livewire::test(OperationsHealthPage::class);
        $page->assertSee('Dependencies')
            ->assertSeeInOrder(['No issues', 'v1 → v2'])->assertSee('Audit')->assertSee('Upgrade');
        $page->set('needsAttention', true)->assertDontSee('Dependencies')
            ->assertSee('Services')->assertSee('Timeout')->assertSee('Unavailable')
            ->assertSee('Runtime')->assertSee('No response');
        self::assertSame('warning', $results->storedCheckResults->firstOrFail()->status);
    }

    public function test_history_chart_uses_the_configured_model_and_latest_twelve_batches_in_run_order(): void
    {
        FilamentHealthPlugin::get()->checkMetadata(['Disk' => ['sample' => 'Disk sample']]);
        $this->useCustomHistoryStore();
        config()->set('health.treat_skipped_as_failure', false);

        $day = now()->startOfDay();
        for ($run = 1; $run <= 13; $run++) {
            $time = $day->copy()->addMinutes(max(2, $run));
            $batch = sprintf('00000000-0000-0000-0000-%012d', $run);
            foreach (['Database' => 'ok', 'Disk' => $run % 2 ? 'warning' : 'ok', 'Queue' => 'skipped'] as $name => $status) {
                DemoHistoryItem::create([
                    'batch' => $batch, 'check_name' => $name, 'check_label' => $name, 'status' => $status,
                    'short_summary' => "{$name} from run {$run}", 'meta' => ['sample' => "Measurement {$run}."], 'ended_at' => $time, 'created_at' => $time,
                ]);
            }

            if ($run === 1) {
                Livewire::test(HealthOverviewWidget::class)->assertSee('Latest run')->assertDontSee('health-run-bars');
            }
        }

        $row = DemoHistoryItem::query()->where('batch', $batch)->where('status', 'ok')->firstOrFail()->getAttributes();
        unset($row['history_key']);
        for ($minute = 14; $minute <= 26; $minute++) {
            $row['created_at'] = $day->copy()->addMinutes($minute);
            DemoHistoryItem::query()->insert($row);
        }
        $row['batch'] = '00000000-0000-0000-0000-000000000002';
        $row['created_at'] = $day->copy()->subDay();
        DemoHistoryItem::query()->insert($row);

        DB::enableQueryLog();
        $chart = Livewire::test(HealthOverviewWidget::class);
        $aggregate = collect(DB::getQueryLog())->first(fn (array $query): bool => count($query['bindings']) === 12 && in_array($row['batch'], $query['bindings'], true));
        self::assertNotNull($aggregate);
        self::assertContains($row['batch'], $aggregate['bindings']);
        self::assertNotContains('00000000-0000-0000-0000-000000000001', $aggregate['bindings']);
        $chart->assertSee('Last 12 runs')->assertDontSee('Latest run')
            ->assertDontSee('health-run-00000000-0000-0000-0000-000000000001')
            ->assertSeeInOrder(['health-run-00000000-0000-0000-0000-000000000002', 'Needs attention 0/4', 'health-run-00000000-0000-0000-0000-000000000003', 'Needs attention 1/3']);
        self::assertSame(12, substr_count($chart->html(), 'class="health-run-bar"'));

        $batch = '00000000-0000-0000-0000-000000000003';
        $params = ['run' => $batch, 'needsAttention' => 1];
        $chart->assertSee(OperationsHealthPage::getUrl($params));
        $page = Livewire::withQueryParams($params)->test(OperationsHealthPage::class);
        $page->assertSee('Saved run')->assertSee($day->copy()->addMinutes(3)->isoFormat('LLL'))
            ->assertSee('Back to latest')->assertDontSeeText('Run checks')
            ->assertSee('View details')->assertSee('Disk sample')->assertSee('Measurement 3.')->assertDontSee('Measurement 13.')
            ->assertSee('Disk from run 3')->assertDontSee('Database from run 3')->assertDontSee('Disk from run 13')
            ->set('needsAttention', false)->assertSee('Database from run 3')->assertSet('run', $batch);
        $kernel = $this->createMock(Kernel::class);
        $kernel->expects(self::never())->method('call');
        Artisan::swap($kernel);
        $page->call('refresh')->assertSee('Saved run');
        DemoHistoryItem::query()->where('batch', $batch)->delete();
        $page->call('$refresh')->assertSee('This run is no longer available.')->assertDontSee('Disk from run 13');

        Livewire::withQueryParams(['run' => 'invalid'])->test(OperationsHealthPage::class)
            ->assertSee('This run is no longer available.');
    }

    public function test_check_details_only_offer_additional_information_and_allowed_metadata(): void
    {
        $message = str_repeat('Timeout waiting for a worker. ', 8) . '<script>alert(1)</script>';
        $results = new StoredCheckResults;
        $results->addCheck(new StoredCheckResult('Queue', 'Queue workers', $message, 'Five pending jobs', 'failed', [
            'pending' => 0, 'paused' => false, 'internal' => 'private-token', 'nested' => ['secret' => 'private-nested'],
        ]));
        $results->addCheck(new StoredCheckResult('Cache', notificationMessage: 'Ready', shortSummary: 'Ok', status: 'ok', meta: ['pending' => 'private-cache']));
        $this->storeResults($results);

        $page = Livewire::test(OperationsHealthPage::class)->assertDontSee('data-check=');
        $componentId = $page->instance()->getId();
        self::assertIsString($componentId);
        $dialogId = $componentId . '-check-' . sha1('Queue');
        $page->assertSeeInOrder([
            'aria-controls="' . $dialogId . '"',
            '<template x-teleport="body">',
            'aria-labelledby="' . $dialogId . '-title"',
        ], false);
        $page->assertSee('Five pending jobs')->assertSee($message)->assertSee(Str::limit($message, 160))
            ->assertDontSee($message, false)->assertDontSee('private-token')->assertDontSee('private-cache');
        self::assertSame(1, substr_count($page->html(), 'class="filament-spatie-health health-check-details"'));

        FilamentHealthPlugin::get()->checkMetadata([
            'Queue' => ['pending' => 'Pending jobs', 'paused' => 'Paused', 'nested' => 'Nested metadata', 'absent' => 'Missing value'],
        ]);
        $page->call('$refresh')->assertSee('Pending jobs')->assertSee('Paused')->assertSeeText('false')
            ->assertDontSee('private-token')->assertDontSee('private-cache')->assertDontSee('private-nested')->assertDontSee('Nested metadata')->assertDontSee('Missing value');
    }

    public function test_the_drawer_loads_only_the_selected_checks_last_ten_outcomes_on_demand(): void
    {
        $this->useCustomHistoryStore();
        if (DB::getDriverName() === 'pgsql') {
            DB::statement("CREATE COLLATION health_nocase (provider = icu, locale = 'und-u-ks-level2', deterministic = false)");
            DB::statement('ALTER TABLE custom_health_history ALTER COLUMN check_name TYPE varchar(255) COLLATE health_nocase');
        } else {
            Schema::table('custom_health_history', fn (Blueprint $table) => $table->string('check_name')->collation('NOCASE')->change());
        }

        $day = now()->startOfDay();
        $diskRuns = [];
        for ($i = 1; $i <= 16; $i++) {
            $batch = sprintf('00000000-0000-0000-0000-%012d', 17 - $i);
            $name = in_array($i, [8, 15], true) ? 'disk' : 'Disk';
            $time = $day->copy()->addMinutes(intdiv($i, 2));
            $status = $name === 'disk' ? 'crashed' : ($i % 2 === 0 ? 'ok' : 'warning');
            DemoHistoryItem::create([
                'batch' => $batch, 'check_name' => $name, 'check_label' => $i === 16 ? 'Renamed disk' : 'Volume',
                'created_at' => $time, 'ended_at' => $time, 'meta' => [], 'short_summary' => '',
                'status' => $status,
            ]);
            if ($name === 'Disk') {
                $diskRuns[$batch] = [$time->toIso8601String(), $status === 'ok' ? 'Passing' : 'Warning'];
            }
        }

        FilamentHealthPlugin::get()->authorizeRunChecks(false);
        DB::enableQueryLog();
        $page = Livewire::test(OperationsHealthPage::class);
        $page->assertSee('Renamed disk')->assertSee('View details')->assertDontSee('Recent history');
        self::assertFalse(collect(DB::getQueryLog())->contains(fn (array $query) => in_array('Disk', $query['bindings'], true)));

        $checkRows = function (string $html) use ($diskRuns): bool {
            $dom = new \DOMDocument;
            $dom->loadHTML($html, LIBXML_NOERROR);
            self::assertCount(0, $dom->getElementsByTagName('a'));
            $rows = $dom->getElementsByTagName('li');
            $expected = array_slice(array_reverse(array_values($diskRuns)), 0, 10);
            self::assertCount(count($expected), $rows);
            foreach ($rows as $index => $row) {
                [$timestamp, $label] = $expected[$index];
                self::assertSame($timestamp, $row->getElementsByTagName('time')->item(0)?->getAttribute('datetime'));
                self::assertStringContainsString($label, $row->textContent);
            }

            return true;
        };
        $page->call('checkHistory', 'Disk')->assertReturned($checkRows);
        Livewire::withQueryParams(['run' => array_keys($diskRuns)[2]])->test(OperationsHealthPage::class)
            ->assertSeeText('Saved run')->assertSeeText('Volume')->assertSee('View details')
            ->call('checkHistory', 'Disk')->assertReturned($checkRows);

        FilamentHealthPlugin::get()->authorize(false);
        $page->call('checkHistory', 'Disk')->assertForbidden();
    }

    public function test_latest_only_store_omits_history_even_when_requested_directly(): void
    {
        $this->storeResults((new StoredCheckResults)->addCheck(new StoredCheckResult('Disk', status: 'ok')));
        Livewire::test(OperationsHealthPage::class)->assertDontSee('View details')
            ->call('checkHistory', 'Disk')->assertReturned('');
    }

    public function test_a_saved_run_url_on_a_latest_only_store_does_not_display_current_results(): void
    {
        $store = $this->createMock(ResultStore::class);
        $store->expects(self::never())->method('latestResults');
        app()->instance(ResultStore::class, $store);

        Livewire::withQueryParams(['run' => '00000000-0000-0000-0000-000000000001'])->test(OperationsHealthPage::class)
            ->assertSee('This run is no longer available.')->assertSee('Back to latest');
    }

    /** @return array<string, array{string|list<string>}> */
    public static function malformedRunSelectors(): array
    {
        return [
            'array' => [['invalid']],
            'empty' => [''],
        ];
    }

    /** @param string|list<string> $selector */
    #[DataProvider('malformedRunSelectors')]
    public function test_a_malformed_run_never_reads_latest_results(string | array $selector): void
    {
        $store = $this->createMock(ResultStore::class);
        $store->expects(self::never())->method('latestResults');
        app()->instance(ResultStore::class, $store);

        Livewire::withQueryParams(['run' => $selector])->test(OperationsHealthPage::class)
            ->assertSee('This run is no longer available.')->assertSee('Back to latest')->assertDontSeeText('Run checks')
            ->call('$refresh')->assertSee('This run is no longer available.');
    }

    public function test_skipped_checks_can_be_excluded_from_the_widget_and_filter(): void
    {
        config()->set('health.treat_skipped_as_failure', false);
        $this->storeResults((new StoredCheckResults)->addCheck(new StoredCheckResult('Optional', 'Optional', status: 'skipped')));

        Livewire::test(HealthOverviewWidget::class)
            ->assertSee('No checks need attention.')->assertSee(OperationsHealthPage::getUrl());
        Livewire::test(OperationsHealthPage::class)->assertSeeText('Optional')
            ->set('needsAttention', true)->assertDontSeeText('Optional')->assertSee('No checks need attention.');
    }

    public function test_widget_groups_multiple_checks_by_severity_and_shows_a_single_check_inline_after_refresh(): void
    {
        $results = new StoredCheckResults;
        $results->addCheck(new StoredCheckResult('Disk', 'Disk space', shortSummary: '86% used', status: 'warning'));
        $results->addCheck(new StoredCheckResult('Redis', 'Redis connection', 'Connection refused', 'Failed', 'failed'));
        $results->addCheck(new StoredCheckResult('Database', status: 'failed'));
        $results->addCheck(new StoredCheckResult('Queue', 'Background queue', status: 'failed'));
        $results->addCheck(new StoredCheckResult('Backups', 'Offsite backups', status: 'crashed'));
        $this->storeResults($results);

        $widget = Livewire::test(HealthOverviewWidget::class);
        $widget->assertSeeInOrder(['Failures', '<span class="health-group-count">3</span>', 'Redis connection', 'Connection refused', 'Database', 'Offsite backups', 'Disk space', '86% used'], false)
            ->assertSee('Background queue')->assertSee('health-group-disclosure')
            ->assertSee('wire:poll.visible.60s', false);

        $results->storedCheckResults = $results->storedCheckResults->where('name', 'Queue');
        $widget->call('$refresh')->assertSee('1 failed')->assertSee('Needs attention (1)')->assertSee('Background queue')->assertDontSeeText('Connection refused')->assertDontSee('health-group-disclosure');
    }

    public function test_widget_and_page_handle_a_store_with_no_results(): void
    {
        $this->storeResults(null);

        Livewire::test(HealthOverviewWidget::class)->assertSee('No check results available yet.')->assertDontSee('Check results from');
        Livewire::test(OperationsHealthPage::class)->assertSee('No check results available yet.')->assertDontSee('Latest run');
    }

    public function test_unauthorized_users_cannot_read_the_widget(): void
    {
        FilamentHealthPlugin::get()->authorize(false);
        $store = $this->createMock(ResultStore::class);
        $store->expects(self::never())->method('latestResults');
        app()->instance(ResultStore::class, $store);

        self::assertFalse(HealthOverviewWidget::canView());
        Livewire::test(HealthOverviewWidget::class)->assertForbidden();
        Livewire::withQueryParams(['run' => '00000000-0000-0000-0000-000000000001'])->test(OperationsHealthPage::class)
            ->assertForbidden();
    }

    public function test_read_only_users_can_view_results_but_cannot_trigger_a_run(): void
    {
        $this->storeResults((new StoredCheckResults)->addCheck(new StoredCheckResult('Disk', status: 'warning')));
        FilamentHealthPlugin::get()->authorizeRunChecks(false);
        $kernel = $this->createMock(Kernel::class);
        $kernel->expects(self::never())->method('call');
        Artisan::swap($kernel);

        Livewire::test(OperationsHealthPage::class)
            ->assertSeeText('Disk')->assertDontSeeText('Run checks')
            ->call('refresh')->assertForbidden();
    }

    public function test_an_operator_can_run_checks_and_permission_is_rechecked_after_render(): void
    {
        $this->storeResults(null);
        $plugin = FilamentHealthPlugin::get()->authorizeRunChecks(fn (): bool => true);
        $kernel = $this->createMock(Kernel::class);
        $kernel->expects(self::once())->method('call')->with(RunHealthChecksCommand::class)->willReturn(0);
        Artisan::swap($kernel);

        $page = Livewire::test(OperationsHealthPage::class)->assertSeeText('Run checks');
        $page->call('refresh')->assertDispatched('refresh-component');
        $plugin->authorizeRunChecks(fn (): bool => false);
        $page->call('refresh')->assertForbidden();
    }

    public function test_widget_respects_the_custom_pages_access_rule(): void
    {
        $page = new class extends HealthCheckResults
        {
            public static function canAccess(): bool
            {
                return false;
            }
        };
        FilamentHealthPlugin::get()->usingPage($page::class);

        self::assertFalse(HealthOverviewWidget::canView());
    }
}

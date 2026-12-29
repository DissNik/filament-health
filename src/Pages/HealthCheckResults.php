<?php

namespace Dissnik\FilamentHealth\Pages;

use Carbon\Carbon;
use Dissnik\FilamentHealth\FilamentHealthPlugin;
use Dissnik\FilamentHealth\History\HistoryStore;
use Dissnik\FilamentHealth\Pages\Concerns\HasSelectedHealthRun;
use Dissnik\FilamentHealth\Support\ChecksNeedingAttention;
use Dissnik\FilamentHealth\Support\Deployment;
use Dissnik\FilamentHealth\Support\HealthCard;
use Filament\Actions\Action;
use Filament\Notifications\Notification;
use Filament\Pages\Page;
use Illuminate\Contracts\Support\Htmlable;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Str;
use Livewire\Attributes\Renderless;
use Livewire\Attributes\Url;
use Spatie\Health\Commands\RunHealthChecksCommand;
use Spatie\Health\Models\HealthCheckResultHistoryItem;
use Spatie\Health\ResultStores\EloquentHealthResultStore;
use Spatie\Health\ResultStores\ResultStore;
use Spatie\Health\ResultStores\StoredCheckResults\StoredCheckResult;
use Spatie\Health\ResultStores\StoredCheckResults\StoredCheckResults;
use Throwable;
use UnitEnum;

class HealthCheckResults extends Page
{
    use HasSelectedHealthRun;

    private const EXACT_NAME_PREDICATES = [
        'mysql' => 'check_name = CAST(? AS BINARY)',
        'mariadb' => 'check_name = CAST(? AS BINARY)',
        'sqlite' => 'check_name = ? COLLATE BINARY',
        'pgsql' => 'CAST(check_name AS text) COLLATE "C" = ?',
        'sqlsrv' => 'CONVERT(varbinary(max), CONVERT(nvarchar(max), check_name)) = CONVERT(varbinary(max), CONVERT(nvarchar(max), ?))',
    ];

    /**
     * @var array<string, string>
     */
    protected $listeners = ['refresh-component' => '$refresh'];

    protected string $view = 'filament-spatie-health::pages.health-check-results';

    #[Url]
    public bool $needsAttention = false;

    protected function getHeaderActions(): array
    {
        if ($this->run !== null) {
            return [
                Action::make('backToLatest')
                    ->label(__('filament-spatie-health::health.back_to_latest'))
                    ->url(static::getUrl()),
            ];
        }

        return [
            Action::make(__('filament-spatie-health::health.pages.health_check_results.buttons.refresh'))
                ->label(__('filament-spatie-health::health.pages.health_check_results.buttons.run_checks'))
                ->authorize(fn (): bool => $this->canRunChecks())
                ->button()
                ->action('refresh'),
        ];
    }

    public function getHeading(): string | Htmlable
    {
        return __('filament-spatie-health::health.pages.health_check_results.heading');
    }

    public static function getNavigationGroup(): string | UnitEnum | null
    {
        return FilamentHealthPlugin::get()->getNavigationGroup();
    }

    public static function getNavigationLabel(): string
    {
        return FilamentHealthPlugin::get()->getNavigationLabel();
    }

    public static function getNavigationSort(): ?int
    {
        return FilamentHealthPlugin::get()->getNavigationSort();
    }

    public static function getNavigationIcon(): string
    {
        return FilamentHealthPlugin::get()->getNavigationIcon();
    }

    public function getTitle(): string | Htmlable
    {
        return FilamentHealthPlugin::get()->getNavigationLabel();
    }

    public bool $showHistory = false;

    public string $historyCheck = '';

    public int $historyPage = 1;

    public function showChecks(bool $attention): void
    {
        $this->needsAttention = $attention;
        $this->showHistory = false;
    }

    public function updatedHistoryCheck(): void
    {
        $this->historyPage = 1;
    }

    /** @return array<string,mixed> */
    private function history(?StoredCheckResults $results): array
    {
        $show = $this->run === null && HistoryStore::enabled();
        $view = ['historyEnabled' => $show, 'historyOptions' => [], 'historyRows' => [], 'historyMore' => false, 'historyUnavailable' => false];
        if (! $show || ! $this->showHistory) {
            return $view;
        }

        abort_unless(static::canAccess() && FilamentHealthPlugin::get()->isAuthorized(), 403);

        try {
            $labels = [];
            foreach ($results->storedCheckResults ?? [] as $check) {
                $labels[$check->name] = HealthCard::label($check);
            }
            foreach (HistoryStore::query()->distinct()->orderBy('check_name')->pluck('check_name') as $name) {
                if (is_string($name)) {
                    $view['historyOptions'][$name] = $labels[$name] ?? $name;
                }
            }
            if (! isset($view['historyOptions'][$this->historyCheck])) {
                $latest = HistoryStore::changes()->orderByDesc('id')->value('check_name');
                $this->historyCheck = is_string($latest) ? $latest : (string) array_key_first($view['historyOptions']);
                $this->historyPage = 1;
            }
            $rows = HistoryStore::changes()->where('check_name', $this->historyCheck)->orderByDesc('id')
                ->offset((max(1, $this->historyPage) - 1) * 10)->limit(11)->get();
            $view['historyMore'] = $rows->count() > 10;
            foreach ($rows->take(10) as $row) {
                if (! is_string($row->payload)) {
                    throw new \UnexpectedValueException('Invalid check data');
                }
                $row->payload = json_decode($row->payload, true, flags: JSON_THROW_ON_ERROR);
                $view['historyRows'][] = $row;
            }
        } catch (Throwable) {
            $view['historyUnavailable'] = true;
        }

        return $view;
    }

    protected function getViewData(): array
    {
        /** @var ResultStore $store */
        $store = app(ResultStore::class);
        $checkResults = $this->run === null ? $store->latestResults() : $this->savedRun($store, $this->run);
        $cards = FilamentHealthPlugin::get()->cards($checkResults);
        $attentionResults = ChecksNeedingAttention::from($cards);

        return $this->history($checkResults) + [
            'healthPlugin' => FilamentHealthPlugin::get(),
            'deployedAt' => Deployment::time(),
            'lastRanAt' => $checkResults ? Carbon::instance($checkResults->finishedAt) : null,
            'checkResults' => $checkResults,
            'totalCount' => $cards->count(),
            'visibleResults' => $this->needsAttention ? $attentionResults : $cards,
            'hasCheckHistory' => $store instanceof EloquentHealthResultStore,
            'attentionCount' => $attentionResults->count(),
        ];
    }

    #[Renderless]
    public function checkHistory(string $name, ResultStore $store): string
    {
        abort_unless(static::canAccess() && FilamentHealthPlugin::get()->isAuthorized(), 403);

        if (! $store instanceof EloquentHealthResultStore) {
            return '';
        }

        /** @var class-string<HealthCheckResultHistoryItem> $model */
        $model = $store::determineHistoryItemModel();

        $query = $model::query();
        $historyItem = $query->getModel();
        $driver = $historyItem->getConnection()->getDriverName();
        $exactName = self::EXACT_NAME_PREDICATES[$driver] ?? 'check_name = ?';

        $outcomes = $query->whereRaw($exactName, [$name])
            ->latest('created_at')
            ->orderByDesc($historyItem->getIncrementing() ? $historyItem->getKeyName() : 'batch')
            ->limit(10)
            ->get(['created_at', 'status', 'meta'])
            ->each(function (HealthCheckResultHistoryItem $item) use ($name): void {
                $item->status = HealthCard::status(new StoredCheckResult($name, status: $item->status, meta: $item->meta));
            });

        return view('filament-spatie-health::pages.check-history', [
            'outcomes' => $outcomes,
        ])->render();
    }

    private function savedRun(ResultStore $store, string $batch): ?StoredCheckResults
    {
        abort_unless(static::canAccess() && FilamentHealthPlugin::get()->isAuthorized(), 403);

        if (! $store instanceof EloquentHealthResultStore || ! Str::isUuid($batch)) {
            return null;
        }

        /** @var class-string<HealthCheckResultHistoryItem> $model */
        $model = $store::determineHistoryItemModel();
        $items = $model::query()->where('batch', $batch)->latest('created_at')->get();
        $latest = $items->first();

        if ($latest === null) {
            return null;
        }

        $checks = $items->map(fn (HealthCheckResultHistoryItem $item) => new StoredCheckResult(
            name: $item->check_name,
            label: $item->check_label,
            notificationMessage: $item->notification_message,
            shortSummary: $item->short_summary ?? '',
            status: $item->status,
            meta: $item->meta,
        ));

        return new StoredCheckResults($latest->created_at, $checks);
    }

    public function refresh(): void
    {
        if ($this->run !== null) {
            return;
        }

        abort_unless($this->canRunChecks(), 403);

        Artisan::call(RunHealthChecksCommand::class);

        $this->dispatch('refresh-component');

        Notification::make()
            ->title(__('filament-spatie-health::health.pages.health_check_results.notifications.results_refreshed'))
            ->success()
            ->send();
    }

    private function canRunChecks(): bool
    {
        return static::canAccess() && FilamentHealthPlugin::get()->isAuthorizedToRunChecks();
    }

    public static function canAccess(): bool
    {
        return FilamentHealthPlugin::get()->isAuthorized();
    }
}

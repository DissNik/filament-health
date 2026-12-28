<?php

namespace Dissnik\FilamentHealth\Widgets;

use Carbon\Carbon;
use Dissnik\FilamentHealth\FilamentHealthPlugin;
use Dissnik\FilamentHealth\Support\ChecksNeedingAttention;
use Filament\Widgets\Widget;
use Illuminate\Support\Collection;
use Spatie\Health\Models\HealthCheckResultHistoryItem;
use Spatie\Health\ResultStores\EloquentHealthResultStore;
use Spatie\Health\ResultStores\ResultStore;
use Spatie\Health\ResultStores\StoredCheckResults\StoredCheckResult;
use Spatie\Health\ResultStores\StoredCheckResults\StoredCheckResults;

class HealthOverviewWidget extends Widget
{
    private const HISTORY_RUNS = 12;

    protected string $view = 'filament-spatie-health::widgets.health-overview';

    public static function canView(): bool
    {
        $plugin = FilamentHealthPlugin::get();

        return $plugin->isAuthorized() && $plugin->getPage()::canAccess();
    }

    protected function getViewData(): array
    {
        abort_unless(static::canView(), 403);

        $store = app(ResultStore::class);
        $results = $store->latestResults();
        $cards = FilamentHealthPlugin::get()->cards($results);
        $attention = ChecksNeedingAttention::from($cards);
        $page = FilamentHealthPlugin::get()->getPage();

        return [
            'resultsPage' => $page,
            'recentRuns' => $results ? $this->recentRuns($store) : collect(),
            'statusCounts' => $cards->countBy('status'),
            'checksByStatus' => $attention->groupBy('status'),
            'attentionCount' => $attention->count(),
            'totalCount' => $cards->count(),
            'lastRanAt' => $results ? Carbon::instance($results->finishedAt) : null,
            'allChecksUrl' => $page::getUrl(),
            'attentionUrl' => $page::getUrl(['needsAttention' => 1]),
        ];
    }

    /** @return Collection<int, covariant object> */
    private function recentRuns(ResultStore $store): Collection
    {
        if (! $store instanceof EloquentHealthResultStore) {
            return new Collection;
        }

        /** @var class-string<HealthCheckResultHistoryItem> $model */
        $model = $store::determineHistoryItemModel();
        $rows = $model::query()
            ->whereIn('batch', $this->recentBatchIds($model))
            ->orderBy('created_at')
            ->orderBy('batch')
            ->get(['batch', 'created_at', 'check_name', 'status', 'meta']);

        $runs = [];
        foreach ($rows->groupBy('batch') as $batch => $items) {
            $time = $items[$items->count() - 1]->created_at;
            $results = new StoredCheckResults($time);
            foreach ($items as $item) {
                $results->addCheck(new StoredCheckResult($item->check_name, status: $item->status, meta: $item->meta));
            }
            $cards = FilamentHealthPlugin::get()->cards($results);
            $runs[] = (object) [
                'batch' => $batch,
                'created_at' => $time,
                'total_count' => $cards->count(),
                'attention_count' => ChecksNeedingAttention::from($cards)->count(),
            ];
        }

        return collect($runs)->sortBy([['created_at', 'asc'], ['batch', 'asc']])->values();
    }

    /**
     * @param  class-string<HealthCheckResultHistoryItem>  $model
     * @return list<string>
     */
    private function recentBatchIds(string $model): array
    {
        $batches = [];
        $before = null;

        do {
            $times = $model::query()
                ->when($before !== null, fn ($query) => $query->where('created_at', '<', $before))
                ->distinct()
                ->latest('created_at')
                ->limit(self::HISTORY_RUNS)
                ->toBase()
                ->pluck('created_at');

            $runs = $model::query()
                ->whereIn('created_at', $times)
                ->whereNotIn('batch', $batches)
                ->groupBy('batch')
                ->orderByRaw('MAX(created_at) DESC')
                ->orderByDesc('batch')
                ->limit(self::HISTORY_RUNS - count($batches))
                ->get(['batch']);

            foreach ($runs as $run) {
                $batches[] = $run->batch;
            }
            $before = $times->last();
        } while ($times->count() === self::HISTORY_RUNS && count($batches) < self::HISTORY_RUNS);

        return $batches;
    }
}

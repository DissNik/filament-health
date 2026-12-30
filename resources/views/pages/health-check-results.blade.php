<x-filament-panels::page>
    <div class="filament-spatie-health">
        @if ($run !== null && $checkResults === null)
            <p class="health-results-empty">
                <x-filament::icon icon="heroicon-o-clock" aria-hidden="true" />
                {{ __('filament-spatie-health::health.run_unavailable') }}
            </p>
        @else
            @if ($run === null)
                <dl class="health-dates">
                    @foreach (['deployed_at' => $deployedAt, 'checked_at' => $lastRanAt] as $key => $date)
                        <div>
                            <dt>
                                <x-filament::icon
                                    :icon="$key === 'deployed_at' ? 'heroicon-o-rocket-launch' : 'heroicon-o-clock'"
                                    class="health-date-icon"
                                />
                                {{ __('filament-spatie-health::health.' . $key) }}
                            </dt>
                            <dd>
                                @if ($date)
                                    <time datetime="{{ $date->toIso8601String() }}">{{ $date->copy()->setTimezone(date_default_timezone_get())->isoFormat('D MMMM YYYY, HH:mm') }} {{ $date->copy()->setTimezone(date_default_timezone_get())->format('T') }}</time>
                                @else
                                    {{ __('filament-spatie-health::health.unknown_date') }}
                                @endif
                            </dd>
                        </div>
                    @endforeach
                </dl>
            @endif
            <div class="health-results-toolbar">
                <div class="health-filter-tabs" role="group" aria-label="{{ __('filament-spatie-health::health.pages.health_check_results.heading') }}">
                    <button type="button" aria-pressed="{{ !$showHistory && !$needsAttention ? 'true' : 'false' }}" wire:click="showChecks(false)">
                        {{ __('filament-spatie-health::health.all_checks') }}
                        <span>{{ $totalCount }}</span>
                    </button>
                    <button type="button" aria-pressed="{{ !$showHistory && $needsAttention ? 'true' : 'false' }}" wire:click="showChecks(true)">
                        {{ __('filament-spatie-health::health.needs_attention') }}
                        <span>{{ $attentionCount }}</span>
                    </button>
                    @if ($historyEnabled)
                        <button type="button" aria-pressed="{{ $showHistory ? 'true' : 'false' }}" wire:click="$set('showHistory', true)">
                            {{ __('filament-spatie-health::journal.tab') }}
                        </button>
                    @endif
                </div>

                @if ($run !== null && $lastRanAt)
                    <div class="health-run-time">
                        <x-filament::icon icon="heroicon-o-clock" aria-hidden="true" />
                        <span>{{ __('filament-spatie-health::health.saved_run') }} · <time datetime="{{ $lastRanAt->toIso8601String() }}" title="{{ $lastRanAt->isoFormat('LLLL') }}">{{ $lastRanAt->isoFormat('LLL') }}</time></span>
                    </div>
                @endif
            </div>

            @if ($historyEnabled && $showHistory)
                @include('filament-spatie-health::pages.health-journal')
            @elseif ($visibleResults?->isNotEmpty())
                <ul class="health-result-grid">
                    @foreach ($visibleResults as $card)
                        @include('filament-spatie-health::pages.check-result-card')
                    @endforeach
                </ul>
            @else
                <p class="health-results-empty">
                    <x-filament::icon :icon="$checkResults?->storedCheckResults->isNotEmpty() ? 'heroicon-o-check-circle' : 'heroicon-o-clock'" aria-hidden="true" />
                    {{ __($checkResults?->storedCheckResults->isNotEmpty() ? 'filament-spatie-health::health.none_need_attention' : 'filament-spatie-health::health.no_results') }}
                </p>
            @endif
        @endif
    </div>
</x-filament-panels::page>

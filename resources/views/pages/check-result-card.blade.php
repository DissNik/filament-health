@php
    $label = $card->label;
    $grouped = $card->icon !== null;
    $first = $card->checks[0];
    $message = \Dissnik\FilamentHealth\Support\HealthCard::message($first);
    $firstRows = \Dissnik\FilamentHealth\Support\PackageRow::forCheck($first);
    $hasDetails = $hasCheckHistory || $grouped || $firstRows !== [] || $healthPlugin->getCheckMetadata($first) !== []
        || (filled($message) && $card->messages[0] !== $message && (filled($first->notificationMessage) || strlen($message) > 160))
        || (filled($first->shortSummary) && $first->shortSummary !== $message && strcasecmp($first->shortSummary, $first->status) !== 0);
@endphp

<li class="health-result-card" data-severity="{{ $card->status }}" wire:key="health-check-{{ $card->name }}">
    <div class="health-result-heading">
        <x-filament-spatie-health::check-icon :name="$card->name" :icon="$card->icon" class="health-result-icon" />
        <x-filament-spatie-health::status-badge :status="$card->status" />
    </div>
    <h2>{{ $label }}</h2>
    @foreach ($card->messages as $preview)
        @if (filled($preview))
            <p>{{ $preview }}</p>
        @endif
    @endforeach

    @if ($hasDetails)
        @php
            $dialogId = $this->getId() . '-check-' . sha1($card->name);
        @endphp
        <div class="health-result-actions">
            <x-filament::link tag="button" type="button" size="sm" aria-haspopup="dialog"
                :aria-controls="$dialogId"
                :aria-label="__('filament-spatie-health::health.view_details') . ' · ' . $label"
                x-on:click="$dispatch('open-modal', { id: $el.getAttribute('aria-controls') })">
                {{ __('filament-spatie-health::health.view_details') }}
            </x-filament::link>
        </div>

        @teleport('body')
            <x-filament::modal
                :id="$dialogId"
                :aria-labelledby="$dialogId . '-title'"
                slide-over
                sticky-header
                width="md"
            >
                <x-slot name="header">
                    <div class="filament-spatie-health health-details-header">
                        <x-filament-spatie-health::check-icon :name="$card->name" :icon="$card->icon" class="health-result-icon" />
                        <div>
                            <h2 id="{{ $dialogId }}-title">{{ $label }}</h2>
                            <time datetime="{{ $lastRanAt->toIso8601String() }}" title="{{ $lastRanAt->isoFormat('LLLL') }}">
                                {{ $lastRanAt->isoFormat('lll') }}
                            </time>
                        </div>
                    </div>
                </x-slot>

                <div class="filament-spatie-health health-check-details">
                    @foreach ($card->checks as $result)
                        @php
                            $status = \Dissnik\FilamentHealth\Support\HealthCard::status($result);
                            $message = \Dissnik\FilamentHealth\Support\HealthCard::message($result);
                            $summary = $result->shortSummary;
                            $hasAdditionalSummary = filled($summary) && $summary !== $message && strcasecmp($summary, $result->status) !== 0;
                            $rows = $loop->first ? $firstRows : \Dissnik\FilamentHealth\Support\PackageRow::forCheck($result);
                            $metadata = $healthPlugin->getCheckMetadata($result);
                        @endphp
                        @if ($rows !== [])
                            @include('filament-spatie-health::pages.package-details')
                        @else
                            @if ($grouped)
                                <h3>{{ \Dissnik\FilamentHealth\Support\HealthCard::label($result) }}</h3>
                            @endif
                            <div class="health-details-result" data-severity="{{ $status }}">
                                <x-filament-spatie-health::status-badge :status="$status" />
                                @if ($hasAdditionalSummary)
                                    <strong>{{ $summary }}</strong>
                                @endif
                                @if (filled($message))
                                    <p>{{ $message }}</p>
                                @endif
                            </div>
                        @endif
                        @if ($metadata !== [])
                            <section>
                                <h3>{{ __('filament-spatie-health::health.recorded_values') }}</h3>
                                <dl>
                                    @foreach ($metadata as $field)
                                        <div>
                                            <dt>{{ $field['label'] }}</dt>
                                            <dd>{{ is_bool($field['value']) ? json_encode($field['value']) : $field['value'] }}</dd>
                                        </div>
                                    @endforeach
                                </dl>
                            </section>
                        @endif
                        @if ($hasCheckHistory)
                            <div x-data="{ history: null }" data-dialog="{{ $dialogId }}" data-check="{{ $result->name }}"
                                x-on:open-modal.window="if ($event.detail.id === $el.dataset.dialog) history = await $wire.checkHistory($el.dataset.check)">
                                <x-filament::loading-indicator x-show="history === null" />
                                <div x-html="history"></div>
                            </div>
                        @endif
                    @endforeach
                </div>
            </x-filament::modal>
        @endteleport
    @endif
</li>

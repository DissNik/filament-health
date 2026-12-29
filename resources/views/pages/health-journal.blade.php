<section class="health-journal">
    <div class="journal-heading">
        <h2>{{ __('filament-spatie-health::journal.heading') }}</h2>
        @if ($historyOptions)
            <select wire:model.live="historyCheck" aria-label="{{ __('filament-spatie-health::journal.select') }}">
                @foreach ($historyOptions as $name => $label)
                    <option value="{{ $name }}" @selected($name === $historyCheck)>{{ $label }}</option>
                @endforeach
            </select>
        @endif
    </div>

    @if ($historyUnavailable)
        <p role="alert">{{ __('filament-spatie-health::journal.unavailable') }}</p>
    @elseif (!$historyRows)
        <p>{{ __('filament-spatie-health::journal.empty') }}</p>
    @else
        <ol aria-live="polite">
            @foreach ($historyRows as $item)
                @php
                    $data = $item->payload;
                    $was = $data['before'];
                    $now = $data['after'];
                    $state = $now['status'];
                    $date = static fn ($at) => \Carbon\CarbonImmutable::createFromTimestamp($at, date_default_timezone_get())->isoFormat('D MMMM YYYY, HH:mm');
                    $describe = static fn ($reading) => \Dissnik\FilamentHealth\History\HistoryStore::describe($item->check_name, $reading);
                @endphp
                <li wire:key="history-{{ $item->id }}" data-severity="{{ $state }}">
                    <time>{{ $date($item->checked_at) }}</time>
                    <h3>{{ $describe($now) }}</h3>
                    @if ($was)
                        <p>{{ __('filament-spatie-health::journal.before') }} · {{ $describe($was) }}</p>
                    @endif
                    @if ($data['interrupted'] && !in_array($state, ['crashed','skipped'], true))
                        <p>{{ __('filament-spatie-health::journal.resumed') }}</p>
                    @endif
                    @if ($data['versions'])
                        <div class="journal-versions">
                            <strong>{{ __('filament-spatie-health::journal.updated') }}</strong>
                            @foreach ($data['versions'] as $version)
                                <div><span>{{ $version['name'] }}</span><span>{{ $version['version'] }} → {{ $version['latest'] }}</span></div>
                            @endforeach
                        </div>
                    @endif
                    @if (!empty($now['details']) || !empty($was['details']))
                        <details>
                            <summary>{{ __('filament-spatie-health::journal.packages') }}</summary>
                            @foreach (['after' => $now, 'before' => $was] as $when => $reading)
                                @if (!empty($reading['details']))
                                    <strong>{{ __('filament-spatie-health::journal.' . $when) }}</strong>
                                    @foreach ($reading['details'] as $pkg)
                                        <p>{{ $pkg['name'] }} {{ $pkg['version'] ?? '' }}
                                            @isset($pkg['latest']) → {{ $pkg['latest'] }} @endisset
                                            @isset($pkg['advisory']) · {{ $pkg['advisory'] }} @endisset
                                            @isset($pkg['via']) · {{ $pkg['via'] }} @endisset
                                            @isset($pkg['severity']) · {{ $pkg['severity'] }} @endisset
                                            @isset($pkg['cvss']) · CVSS {{ $pkg['cvss'] }} @endisset
                                            @if ($pkg['blocked'] ?? false) · {{ __('filament-spatie-health::journal.blocked') }} @endif
                                        </p>
                                    @endforeach
                                @endif
                            @endforeach
                        </details>
                    @endif
                    @if ($data['since'] < $item->checked_at)
                        <p>{{ __('filament-spatie-health::journal.detected') }} · {{ $date($data['since']) }}</p>
                    @endif
                    @if ($item->deployed_at && $item->deployed_at > ($historyRows[$loop->index + 1]->checked_at ?? 0))
                        <p class="journal-deploy">{{ __('filament-spatie-health::health.deployed_at') }} · {{ $date($item->deployed_at) }}</p>
                    @endif
                </li>
            @endforeach
        </ol>
    @endif
    <div class="journal-pages">
        @if ($historyPage > 1)
            <button type="button" wire:click="$set('historyPage', {{ $historyPage - 1 }})">{{ __('filament-spatie-health::journal.newer') }}</button>
        @endif
        @if ($historyMore)
            <button type="button" wire:click="$set('historyPage', {{ $historyPage + 1 }})">{{ __('filament-spatie-health::journal.older') }}</button>
        @endif
    </div>
</section>

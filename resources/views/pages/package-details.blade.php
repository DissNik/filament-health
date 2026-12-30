<section class="health-packages">
    <div class="health-package-heading">
        <h3>{{ \Dissnik\FilamentHealth\Support\HealthCard::label($result) }}</h3>
        <x-filament-spatie-health::status-badge :status="$status" :count="count($rows)" />
    </div>
    <ul class="health-package-list">
        @foreach ($rows as $row)
            <li class="health-package-row">
                <div class="health-package-name">
                    <strong dir="ltr">{{ $row->name }}</strong>
                    @if ($row->version !== null)
                        <span dir="ltr">
                            {{ $row->version }}
                            @if ($row->latest !== null)
                                <span class="health-package-latest">→ {{ $row->latest }}</span>
                            @endif
                        </span>
                    @endif
                </div>
                @if ($row->level !== null)
                    <div class="health-package-risk">
                        <span data-risk="{{ $row->level }}">
                            {{ __('filament-spatie-health::checks.severity.' . $row->level) }}
                            @if ($row->score !== null)
                                · CVSS {{ number_format($row->score, 1) }}/10
                            @endif
                        </span>
                        @if ($row->url !== null)
                            <a href="{{ $row->url }}" target="_blank" rel="noopener noreferrer">
                                {{ $row->advisory ?? __('filament-spatie-health::checks.advisory') }}
                                <x-filament::icon icon="heroicon-m-arrow-top-right-on-square" />
                            </a>
                        @elseif ($row->advisory !== null)
                            <span dir="ltr">{{ $row->advisory }}</span>
                        @endif
                    </div>
                @endif
                @if ($row->description !== null)
                    <p>{{ $row->description }}</p>
                @endif
            </li>
        @endforeach
    </ul>
</section>

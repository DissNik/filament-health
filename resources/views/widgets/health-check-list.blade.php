<ul class="health-check-list">
    @foreach ($checks as $check)
        <li>
            <x-filament-spatie-health::check-icon :name="$check->name" :icon="$check->icon" class="health-row-icon" />
            <div>
                <strong>{{ $check->label ?: $check->name }}</strong>
                @foreach ($check->messages as $message)
                    @if (filled($message))
                        <p>{{ $message }}</p>
                    @endif
                @endforeach
            </div>
            @if ($checks->count() === 1)
                <x-filament-spatie-health::status-badge :status="$status" :count="1" />
            @endif
        </li>
    @endforeach
</ul>

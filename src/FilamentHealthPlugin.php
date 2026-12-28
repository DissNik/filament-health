<?php

namespace Dissnik\FilamentHealth;

use Closure;
use Dissnik\FilamentHealth\Pages\HealthCheckResults;
use Dissnik\FilamentHealth\Support\HealthCard;
use Dissnik\FilamentHealth\Widgets\HealthOverviewWidget;
use Filament\Contracts\Plugin;
use Filament\Pages\Page;
use Filament\Panel;
use Filament\Support\Assets\Css;
use Filament\Support\Concerns\EvaluatesClosures;
use Illuminate\Support\Collection;
use LogicException;
use Spatie\Health\ResultStores\StoredCheckResults\StoredCheckResult;
use Spatie\Health\ResultStores\StoredCheckResults\StoredCheckResults;
use UnitEnum;

/** @phpstan-consistent-constructor */
class FilamentHealthPlugin implements Plugin
{
    use EvaluatesClosures;

    protected bool | Closure $authorizeUsing = true;

    protected bool | Closure $authorizeRunChecksUsing = true;

    protected bool $hasDashboardWidget = false;

    /** @var array<string, array<string, string>> */
    protected array $checkMetadata = [];

    /** @var array<string, array{label: string, icon: string, checks: list<string>}> */
    private array $groups = [];

    protected bool $navigationGroupSet = false;

    /** @var class-string<Page> */
    protected string $page = HealthCheckResults::class;

    protected string | UnitEnum | Closure | null $navigationGroup = null;

    protected int | Closure $navigationSort = 1;

    protected string | Closure $navigationIcon = 'heroicon-o-heart';

    protected string | Closure | null $navigationLabel = null;

    public function register(Panel $panel): void
    {
        $panel
            ->pages([$this->getPage()])
            ->assets([
                Css::make('filament-spatie-health-styles', __DIR__ . '/../resources/dist/plugin.css'),
            ], package: 'dissnik/filament-health');

        if ($this->hasDashboardWidget) {
            $panel->widgets([HealthOverviewWidget::class]);
        }
    }

    public function boot(Panel $panel): void {}

    public function dashboardWidget(bool $enabled = true): static
    {
        $this->hasDashboardWidget = $enabled;

        return $this;
    }

    /** @param array<string, array<string, string>> $fields */
    public function checkMetadata(array $fields): static
    {
        $this->checkMetadata = $fields;

        return $this;
    }

    /** @return list<array{label: string, value: string|int|float|bool}> */
    public function getCheckMetadata(StoredCheckResult $result): array
    {
        $fields = [];

        foreach ($this->checkMetadata[$result->name] ?? [] as $key => $label) {
            $value = $result->meta[$key] ?? null;

            if (is_scalar($value) && $value !== '') {
                $fields[] = ['label' => $label, 'value' => $value];
            }
        }

        return $fields;
    }

    /** @param non-empty-list<string> $checks */
    public function group(string $label, string $icon, array $checks): static
    {
        foreach ($checks as $name) {
            if (isset($this->groups[$name])) {
                throw new LogicException("Check [$name] already belongs to a group.");
            }
            $this->groups[$name] = compact('label', 'icon', 'checks');
        }

        return $this;
    }

    /** @return Collection<int, HealthCard> */
    public function cards(?StoredCheckResults $results): Collection
    {
        $cards = [];
        if ($results === null) {
            return new Collection;
        }
        foreach ($results->storedCheckResults as $result) {
            $group = $this->groups[$result->name] ?? null;
            if ($group === null) {
                $cards[] = new HealthCard($result->name, HealthCard::label($result), null, [$result]);

                continue;
            }

            $key = 'group-' . $group['checks'][0];
            if (! isset($cards[$key])) {
                $members = $results->storedCheckResults
                    ->whereInStrict('name', $group['checks'])
                    ->sortBy(fn (StoredCheckResult $check): int => (int) array_search($check->name, $group['checks'], true))
                    ->values()->all();
                $cards[$key] = new HealthCard($key, $group['label'], $group['icon'], $members);
            }
        }

        return new Collection(array_values($cards));
    }

    public function authorize(bool | Closure $callback = true): static
    {
        $this->authorizeUsing = $callback;

        return $this;
    }

    public function isAuthorized(): bool
    {
        return $this->evaluate($this->authorizeUsing) === true;
    }

    public function authorizeRunChecks(bool | Closure $callback = true): static
    {
        $this->authorizeRunChecksUsing = $callback;

        return $this;
    }

    public function isAuthorizedToRunChecks(): bool
    {
        return $this->isAuthorized() && $this->evaluate($this->authorizeRunChecksUsing) === true;
    }

    public static function get(): static
    {
        $instance = filament('filament-spatie-health');

        if (! $instance instanceof static) {
            throw new LogicException('The Filament Spatie Laravel Health plugin is not registered on the current panel.');
        }

        return $instance;
    }

    public function getId(): string
    {
        return 'filament-spatie-health';
    }

    public static function make(): static
    {
        return new static;
    }

    /** @param class-string<Page> $page */
    public function usingPage(string $page): static
    {
        $this->page = $page;

        return $this;
    }

    /** @return class-string<Page> */
    public function getPage(): string
    {
        return $this->page;
    }

    public function navigationGroup(string | UnitEnum | Closure | null $navigationGroup): static
    {
        $this->navigationGroup = $navigationGroup;
        $this->navigationGroupSet = true;

        return $this;
    }

    public function getNavigationGroup(): string | UnitEnum | null
    {
        $navigationGroup = $this->evaluate($this->navigationGroup);

        if (! is_string($navigationGroup) && ! $navigationGroup instanceof UnitEnum && $navigationGroup !== null) {
            throw new LogicException('The navigation group must resolve to a string, enum, or null.');
        }

        if ($navigationGroup === null && $this->navigationGroupSet === false) {
            return __('filament-spatie-health::health.pages.health_check_results.navigation.group');
        }

        return $navigationGroup;
    }

    public function navigationSort(int | Closure $navigationSort): static
    {
        $this->navigationSort = $navigationSort;

        return $this;
    }

    public function getNavigationSort(): int
    {
        $navigationSort = $this->evaluate($this->navigationSort);

        if (! is_int($navigationSort)) {
            throw new LogicException('The navigation sort must resolve to an integer.');
        }

        return $navigationSort;
    }

    public function navigationIcon(string | Closure $navigationIcon): static
    {
        $this->navigationIcon = $navigationIcon;

        return $this;
    }

    public function getNavigationIcon(): string
    {
        $navigationIcon = $this->evaluate($this->navigationIcon);

        if (! is_string($navigationIcon)) {
            throw new LogicException('The navigation icon must resolve to a string.');
        }

        return $navigationIcon;
    }

    public function navigationLabel(string | Closure | null $navigationLabel): static
    {
        $this->navigationLabel = $navigationLabel;

        return $this;
    }

    public function getNavigationLabel(): string
    {
        $navigationLabel = $this->evaluate($this->navigationLabel);

        if (! is_string($navigationLabel) && $navigationLabel !== null) {
            throw new LogicException('The navigation label must resolve to a string or null.');
        }

        return $navigationLabel ?? __('filament-spatie-health::health.pages.health_check_results.navigation.label');
    }
}

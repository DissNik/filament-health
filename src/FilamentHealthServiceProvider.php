<?php

namespace Dissnik\FilamentHealth;

use Dissnik\FilamentHealth\History\HistoryStore;
use Spatie\LaravelPackageTools\Package;
use Spatie\LaravelPackageTools\PackageServiceProvider;

class FilamentHealthServiceProvider extends PackageServiceProvider
{
    public function packageBooted(): void
    {
        $this->app->booted(function (): void {
            if (HistoryStore::enabled()) {
                $this->loadMigrationsFrom(__DIR__ . '/../database/migrations');
            }
        });
    }

    public function configurePackage(Package $package): void
    {
        $package
            ->name('filament-spatie-health')
            ->hasTranslations()
            ->hasViews();
    }
}

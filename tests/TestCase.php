<?php

namespace Dissnik\FilamentHealth\Tests;

use Dissnik\FilamentHealth\FilamentHealthServiceProvider;
use Filament\FilamentServiceProvider;
use Filament\Notifications\NotificationsServiceProvider;
use Illuminate\Foundation\Testing\LazilyRefreshDatabase;
use Livewire\LivewireServiceProvider;
use Orchestra\Testbench\TestCase as Orchestra;
use Spatie\Health\HealthServiceProvider;
use Spatie\Health\ResultStores\InMemoryHealthResultStore;

class TestCase extends Orchestra
{
    use LazilyRefreshDatabase;

    /** @return array<class-string> */
    protected function getPackageProviders($app): array
    {
        return [
            FilamentHealthServiceProvider::class,
            FilamentServiceProvider::class,
            NotificationsServiceProvider::class,
            HealthServiceProvider::class,
            LivewireServiceProvider::class,
        ];
    }

    public function getEnvironmentSetUp($app): void
    {
        config()->set('database.default', $_SERVER['DB_CONNECTION'] ?? 'testing');
        config()->set('health.result_stores', [InMemoryHealthResultStore::class]);
        config()->set('health.notifications.enabled', false);
    }
}

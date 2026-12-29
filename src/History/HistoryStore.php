<?php

namespace Dissnik\FilamentHealth\History;

use Dissnik\FilamentHealth\Checks\DependencyReports;
use Dissnik\FilamentHealth\Support\Deployment;
use Dissnik\FilamentHealth\Support\HealthCard;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Spatie\Health\Checks\Result;
use Spatie\Health\ResultStores\ResultStore;
use Spatie\Health\ResultStores\StoredCheckResults\StoredCheckResult;
use Spatie\Health\ResultStores\StoredCheckResults\StoredCheckResults;
use Throwable;

/**
 * An additional store. The primary store still serves the current report.
 *
 * @phpstan-type Reading array{status:string, count:?int, value?:int|float, runtime?:string, cvssMax?:int|float, details?:list<array<string, string|int|float|bool>>}
 * @phpstan-type Payload array{before:?Reading, after:Reading, since:int, versions:list<array{name:string,version:string,latest:string}>, interrupted:bool}
 */
final class HistoryStore implements ResultStore
{
    private const METRICS = [
        'UsedDiskSpace' => 'disk_space_used_percentage',
        'LinuxMemory' => 'memory_used_percentage',
        'DatabaseSize' => 'database_size',
        'DomainExpiration' => 'expires_at',
        'SslCertificate' => 'expires_at',
    ];

    public static function enabled(): bool
    {
        $stores = config('health.result_stores', []);

        return is_array($stores) && (isset($stores[self::class]) || in_array(self::class, $stores, true));
    }

    public static function query(): Builder
    {
        return DB::table('health_check_changes')->where('environment', app()->environment());
    }

    public static function changes(): Builder
    {
        return self::query()->where(function (Builder $query): void {
            $query->whereNotNull('payload->before')->orWhere('payload->after->status', '<>', 'ok')
                ->orWhere('payload->interrupted', true);
        });
    }

    public function latestResults(): ?StoredCheckResults
    {
        return null;
    }

    /** @param Collection<int, Result> $checkResults */
    public function save(Collection $checkResults): void
    {
        $lock = null;

        try {
            // Scheduled runs and the manual button can finish at the same time.
            $lock = fopen(storage_path('framework/health-history.lock'), 'c');
            if (! $lock || ! flock($lock, LOCK_EX)) {
                throw new \RuntimeException('Cannot lock the health journal');
            }
            $at = now()->getTimestamp();
            $deployed = Deployment::time()?->getTimestamp();
            $locks = [];
            $rows = [];
            foreach ($checkResults as $result) {
                $name = $result->check->getName();
                if (! preg_match('/^[a-zA-Z][a-zA-Z0-9_-]{0,63}$/D', $name) || str_contains(strtolower($name), 'pulse_live_')) {
                    continue;
                }

                $after = self::reading($name, (string) $result->status->value, $result->meta);
                $previous = self::query()->where('check_name', $name)->orderByDesc('id')->value('payload');
                /** @var Payload|null $last */
                $last = is_string($previous) ? json_decode($previous, true, flags: JSON_THROW_ON_ERROR) : null;
                // Routine healthy resource fluctuations are not incidents.
                if ($last && $last['after']['status'] === 'ok' && $after['status'] === 'ok'
                    && in_array($name, ['UsedDiskSpace', 'LinuxMemory', 'DatabaseSize'], true)) {
                    continue;
                }
                if ($last && $after == $last['after']) {
                    continue;
                }

                // Preserve the last observation through failed or skipped audits.
                $interrupted = $last && in_array($last['after']['status'], ['crashed', 'skipped'], true);
                $before = $interrupted ? $last['before'] : ($last['after'] ?? null);
                $since = $last && $before && $before['status'] !== 'ok' ? $last['since'] : $at;
                $versions = [];
                if (! empty($before['details']) && ! in_array($after['status'], ['skipped', 'crashed'], true)) {
                    $npm = str_starts_with($name, 'Npm');
                    $locks[(int) $npm] ??= self::versions($npm);
                    foreach ($before['details'] as $entry) {
                        $package = $entry['name'] ?? null;
                        $old = $entry['version'] ?? null;
                        $new = is_string($package) ? ($locks[(int) $npm][$package] ?? null) : null;
                        if (is_string($package) && is_string($old) && $new !== null && $old !== $new) {
                            $versions[$package] = ['name' => $package, 'version' => $old, 'latest' => $new];
                        }
                    }
                }
                $rows[] = [
                    'environment' => app()->environment(), 'check_name' => $name, 'checked_at' => $at,
                    'deployed_at' => $deployed,
                    'payload' => json_encode([
                        'before' => $before, 'after' => $after, 'since' => $since,
                        'versions' => array_values($versions), 'interrupted' => $interrupted,
                    ], JSON_THROW_ON_ERROR),
                ];
            }

            // One statement makes the batch visible as a whole.
            if ($rows) {
                DB::table('health_check_changes')->insert($rows);
            }
        } catch (Throwable $e) {
            // Keep the JSON report available even during a database outage.
            Log::warning('Health history could not be saved.', ['error' => $e::class]);
        } finally {
            if (is_resource($lock)) {
                fclose($lock);
            }
        }
    }

    /** @param Reading $reading */
    public static function describe(string $name, array $reading): string
    {
        $prefix = 'filament-spatie-health::';
        $status = $reading['status'];
        $ok = $status === 'ok';
        $value = $reading['value'] ?? null;
        $state = __($prefix . 'health.status_labels.' . $status);
        if (in_array($status, ['skipped', 'crashed'], true)) {
            return __($prefix . 'checks.' . $status);
        }

        $count = $reading['count'];
        if ($count !== null && in_array($name, ['ComposerSecurity', 'NpmSecurity', 'PhpRuntimeSecurity'], true)) {
            $text = trans_choice($prefix . 'checks.findings', $count);
            if (isset($reading['runtime'])) {
                $text = $reading['runtime'] . ' · ' . $text;
            }

            return isset($reading['cvssMax']) ? $text . ' · ' . __($prefix . 'checks.max_cvss') . ' ' . $reading['cvssMax'] : $text;
        }
        if ($count !== null && in_array($name, ['NpmUpdates', 'ComposerUpdates'], true)) {
            $blocked = count(array_keys(array_column($reading['details'] ?? [], 'blocked'), true, true));

            return trans_choice($prefix . 'checks.updates', $count) . ($blocked ? ' · ' . __($prefix . 'journal.blocked') . ' ' . $blocked : '');
        }
        if ($value !== null) {
            return match ($name) {
                'UsedDiskSpace' => __($prefix . 'checks.disk', ['percent' => $value]),
                'LinuxMemory' => __($prefix . 'checks.memory', ['percent' => $value]),
                'DatabaseSize' => __($prefix . 'checks.database_size', ['size' => $value]),
                'SslCertificate','DomainExpiration' => $state . ' · ' . __($prefix . 'journal.expiry', ['date' => date('d.m.Y', (int) $value)]),
                default => $state,
            };
        }
        $key = match ($name) {
            'Queue' => $ok ? 'queue_ok' : 'queue_failed',
            'Schedule' => $ok ? 'schedule_ok' : 'schedule_failed',
            'Ping' => $ok ? 'ping_ok' : 'ping_failed',
            'DebugMode' => $ok ? 'debug_off' : 'debug_on',
            'Database' => $ok ? 'connected' : 'database_failed',
            'Redis' => $ok ? 'connected' : 'redis_failed',
            'Cache' => $ok ? 'cache_ok' : 'cache_failed',
            'OptimizedApp' => $ok ? 'optimized_ok' : 'optimized_failed',
            default => null,
        };

        return $key ? __($prefix . 'checks.' . $key) : $state . ($count !== null ? ' · ' . $count : '');
    }

    /** @return array<string,string> */
    private static function versions(bool $npm): array
    {
        try {
            return app(DependencyReports::class)->versions($npm);
        } catch (Throwable) {
            return [];
        }
    }

    /**
     * @param  array<string,mixed>  $meta
     * @return Reading
     */
    private static function reading(string $name, string $status, array $meta): array
    {
        $count = $meta['finding_count'] ?? $meta['package_count'] ?? $meta['version_count'] ?? $meta['count'] ?? null;
        $reading = [
            'status' => HealthCard::status(new StoredCheckResult($name, status: $status, meta: $meta)),
            'count' => is_int($count) && $count >= 0 ? $count : null,
        ];
        $value = $meta[self::METRICS[$name] ?? ''] ?? null;
        if (is_int($value) || (is_float($value) && is_finite($value))) {
            $reading['value'] = $value;
        }
        if ($name === 'PhpRuntimeSecurity' && is_string($meta['runtime'] ?? null)) {
            $reading['runtime'] = $meta['runtime'];
        }
        if (is_float($meta['cvss_max'] ?? null) || is_int($meta['cvss_max'] ?? null)) {
            $reading['cvssMax'] = $meta['cvss_max'];
        }

        if (in_array($name, ['ComposerSecurity', 'NpmSecurity', 'ComposerUpdates', 'NpmUpdates'], true) && is_array($meta['packages'] ?? null)) {
            $entries = [];
            foreach ($meta['packages'] as $package) {
                if (! is_array($package) || ! is_string($package['name'] ?? null)) {
                    continue;
                }
                $entry = ['name' => $package['name']];
                foreach (['version', 'latest', 'advisory', 'severity', 'via', 'blocked', 'cvss'] as $field) {
                    if (isset($package[$field]) && is_scalar($package[$field])) {
                        $entry[$field] = $package[$field];
                    }
                }
                $entries[] = $entry;
            }
            sort($entries);
            $reading['details'] = $entries;
        }

        return $reading;
    }
}

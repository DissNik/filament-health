<?php

namespace Dissnik\FilamentHealth\Support;

use Illuminate\Support\Str;
use Spatie\Health\ResultStores\StoredCheckResults\StoredCheckResult;

final readonly class HealthCard
{
    public string $status;

    /** @var list<string> */
    public array $messages;

    /** @param array<int, StoredCheckResult> $checks */
    public function __construct(
        public string $name,
        public string $label,
        public ?string $icon,
        public array $checks,
    ) {
        $statuses = array_map(self::status(...), $checks);
        $priority = ['failed', 'crashed', 'warning', 'skipped', 'maintenance', 'ok'];
        $this->status = array_values(array_intersect($priority, $statuses))[0] ?? $statuses[0];
        $this->messages = array_values(array_map(self::preview(...), $checks));
    }

    public static function label(StoredCheckResult $check): string
    {
        $labels = __('filament-spatie-health::health.labels');

        return is_array($labels) && is_string($labels[$check->name] ?? null) ? $labels[$check->name] : ($check->label ?: $check->name);
    }

    public static function status(StoredCheckResult $check): string
    {
        if ($check->status === 'warning' && ($check->meta['maintenance'] ?? false) === true) {
            return 'maintenance';
        }

        if ($check->status === 'warning' && in_array($check->name, ['ComposerUpdates', 'NpmUpdates'], true)
            && ($check->meta['package_count'] ?? $check->meta['version_count'] ?? 0) > 0
            && is_array($check->meta['packages'] ?? null) && ! in_array(true, array_column($check->meta['packages'], 'blocked'), true)) {
            return 'maintenance';
        }

        if ($check->status === 'failed' && in_array($check->name, ['ComposerSecurity', 'NpmSecurity'], true)
            && is_array($check->meta['packages'] ?? null) && $check->meta['packages'] !== []
            && count($check->meta['packages']) === ($check->meta['finding_count'] ?? 0)) {
            foreach ($check->meta['packages'] as $package) {
                if (! is_array($package) || (isset($package['severity']) && ! is_string($package['severity'])) || in_array(strtolower($package['severity'] ?? ''), ['high', 'critical'], true)) {
                    return 'failed';
                }
            }

            return 'warning';
        }

        return $check->status;
    }

    public static function message(StoredCheckResult $check): string
    {
        return filled($check->notificationMessage) ? (string) $check->notificationMessage : $check->shortSummary;
    }

    private static function preview(StoredCheckResult $check): string
    {
        $meta = $check->meta;
        $message = self::message($check);
        $fallback = Str::limit($message, 160);
        $prefix = 'filament-spatie-health::checks.';
        $ok = $check->status === 'ok';

        if ($check->status === 'skipped') {
            return $message === '' || $message === 'Skipped' ? __($prefix . 'skipped') : $fallback;
        }
        if ($check->status === 'crashed') {
            return match ($check->name) {
                'ComposerUpdates', 'NpmUpdates' => __($prefix . 'updates_failed'),
                'ComposerSecurity', 'NpmSecurity' => __($prefix . 'audit_failed'),
                'Queue', 'Schedule', 'Ping', 'DatabaseSize', 'OptimizedApp', 'Database', 'Redis', 'Cache', 'UsedDiskSpace', 'DebugMode', 'Environment' => __($prefix . 'crashed'),
                default => $fallback,
            };
        }

        if ($check->name === 'Environment' && is_string($meta['actual'] ?? null) && is_string($meta['expected'] ?? null)) {
            /** @var array<string, string> $names */
            $names = __($prefix . 'environments');
            $actual = $names[$meta['actual']] ?? $meta['actual'];
            $expected = $names[$meta['expected']] ?? $meta['expected'];

            return $ok ? __($prefix . 'environment', ['actual' => Str::ucfirst($actual)]) : __($prefix . 'mismatch', compact('expected', 'actual'));
        }

        if (in_array($check->name, ['ComposerUpdates', 'NpmUpdates'], true)) {
            $count = $meta['package_count'] ?? $meta['version_count'] ?? null;
            if (is_int($count) && is_array($meta['packages'] ?? null)) {
                $blocked = [];
                foreach ($meta['packages'] as $package) {
                    if (is_array($package) && ($package['blocked'] ?? false) && is_string($package['version'] ?? null) && is_string($package['name'] ?? null)) {
                        $blocked[] = __($prefix . 'blocked', ['package' => $package['name'] . ' ' . $package['version']]);
                    }
                }
                if ($count || ! $blocked) {
                    $blocked[] = trans_choice($prefix . 'updates', $count);
                }

                return implode("\n", $blocked);
            }
        }

        if (is_int($meta['finding_count'] ?? null)) {
            $summary = trans_choice($prefix . 'findings', $meta['finding_count']);
            if (in_array($check->name, ['ComposerSecurity', 'NpmSecurity', 'DependencySecurity'], true)) {
                return $summary;
            }
            $score = Cvss::number($meta['cvss_max'] ?? null);
            if ($meta['finding_count'] > 0 && $score !== null) {
                $label = $meta['finding_count'] === 1 ? 'CVSS' : __($prefix . 'max_cvss');
                $summary .= ' · ' . $label . ' ' . number_format($score, 1) . '/10';
            }
            if ($check->name === 'PhpRuntimeSecurity') {
                if (is_string($meta['runtime'] ?? null)) {
                    return $meta['runtime'] . ' · ' . $summary;
                }
                if (preg_match('/^PHP [^ ]+ \([^)]+\)/', $message, $runtime)) {
                    return $runtime[0] . ' · ' . $summary;
                }
            }
        }

        return match (true) {
            $check->name === 'DebugMode' && isset($meta['actual']) => __($prefix . ($meta['actual'] ? 'debug_on' : 'debug_off')),
            $check->name === 'Database' && isset($meta['connection_name']) => __($prefix . ($ok ? 'connected' : 'database_failed')),
            $check->name === 'Redis' && isset($meta['connection_name']) => __($prefix . ($ok ? 'connected' : (str_starts_with($message, 'Redis returned a falsy') ? 'redis_unconfirmed' : 'redis_failed'))),
            $check->name === 'Cache' && isset($meta['driver']) => __($prefix . ($ok ? 'cache_ok' : 'cache_failed')),
            $check->name === 'UsedDiskSpace' && is_numeric($meta['disk_space_used_percentage'] ?? null) => __($prefix . 'disk', ['percent' => $meta['disk_space_used_percentage']]),
            $check->name === 'DomainExpiration' && ! isset($meta['expires_at']) && ! $ok => __($prefix . 'domain_unknown'),
            $check->name === 'DatabaseSize' && is_numeric($meta['database_size'] ?? null) => __($prefix . 'database_size', ['size' => $meta['database_size']]),
            $check->name === 'Queue' && ($ok || str_starts_with($message, 'Queue jobs running failed.')) => __($prefix . ($ok ? 'queue_ok' : 'queue_failed')),
            $check->name === 'Schedule' => __($prefix . ($ok ? 'schedule_ok' : 'schedule_failed')),
            $check->name === 'Ping' && in_array($check->shortSummary, ['Reachable', 'Unreachable'], true) => __($prefix . ($ok ? 'ping_ok' : 'ping_failed')),
            $check->name === 'OptimizedApp' => __($prefix . ($ok ? 'optimized_ok' : 'optimized_failed')),
            default => $fallback,
        };
    }
}

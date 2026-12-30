<?php

namespace Dissnik\FilamentHealth\Support;

use Spatie\Health\ResultStores\StoredCheckResults\StoredCheckResult;

final readonly class PackageRow
{
    private function __construct(
        public string $name,
        public ?string $version,
        public ?string $latest = null,
        public ?string $level = null,
        public ?float $score = null,
        public ?string $advisory = null,
        public ?string $url = null,
        public ?string $description = null,
    ) {}

    /** @return list<self> */
    public static function forCheck(StoredCheckResult $check): array
    {
        $packages = $check->meta['packages'] ?? null;
        if (! is_array($packages) || ! array_is_list($packages) || ! in_array($check->status, ['warning', 'failed'], true)) {
            return [];
        }

        $audit = in_array($check->name, ['ComposerSecurity', 'NpmSecurity', 'DependencySecurity'], true);
        if (! $audit && ! in_array($check->name, ['ComposerUpdates', 'NpmUpdates'], true)) {
            return [];
        }

        $lines = explode("\n", trim((string) $check->notificationMessage));
        $rows = [];
        $blocked = 0;
        foreach ($packages as $index => $package) {
            if (! is_array($package) || ($name = self::text($package['name'] ?? null)) === null) {
                return [];
            }
            $version = self::text($package['version'] ?? null);

            if (! $audit) {
                $latest = self::text($package['latest'] ?? null);
                $isBlocked = ($package['blocked'] ?? false) === true;
                if ($version === null || (! $isBlocked && $latest === null)) {
                    return [];
                }
                $blocked += (int) $isBlocked;
                $rows[] = $isBlocked
                    ? new self($name, $version, description: __('filament-spatie-health::checks.no_safe_update'))
                    : new self($name, $version, $latest);

                continue;
            }

            $id = self::text($package['advisory'] ?? null);
            $via = self::text($package['via'] ?? null);
            $title = self::text($package['title'] ?? null);
            $url = self::text($package['url'] ?? null);
            if ($via !== null) {
                $title = self::text(__('filament-spatie-health::checks.dependency_via', ['via' => $via]));
            } elseif ($title === null && filled($check->notificationMessage)) {
                $legacy = count($lines) === count($packages)
                    ? self::legacyAdvisory($lines[$index], $name, $check->name === 'ComposerSecurity' ? $id : null)
                    : null;
                if ($legacy === null) {
                    return [];
                }
                [$title, $url] = $legacy;
            }
            $rows[] = new self(
                $name,
                $version,
                level: SecurityFindings::level(self::text($package['severity'] ?? null) ?? ''),
                score: Cvss::number($package['cvss'] ?? null),
                advisory: $id,
                url: self::advisoryUrl($url),
                description: $title,
            );
        }

        $count = $audit ? ($check->meta['finding_count'] ?? null) : ($check->meta['package_count'] ?? $check->meta['version_count'] ?? null);

        return $count === count($rows) - $blocked ? $rows : [];
    }

    /**
     * Reports before 4.3 stored titles and URLs only in the notification text.
     * Match the package and Composer ID before extracting a potentially multi-part title.
     *
     * @return array{string, string}|null
     */
    private static function legacyAdvisory(string $line, string $name, ?string $composerId): ?array
    {
        $marker = ' · ' . $name . ' — ' . ($composerId !== null ? $composerId . ' — ' : '');
        $start = strpos($line, $marker);
        $end = strrpos($line, ' — ');
        if ($start === false || $end === false || $end <= $start + strlen($marker)) {
            return null;
        }
        $start += strlen($marker);

        return [substr($line, $start, $end - $start), trim(substr($line, $end + strlen(' — ')))];
    }

    private static function advisoryUrl(?string $url): ?string
    {
        if ($url === null || ! str_starts_with($url, 'https://') || ! filter_var($url, FILTER_VALIDATE_URL)) {
            return null;
        }

        return parse_url($url, PHP_URL_USER) === null ? $url : null;
    }

    private static function text(mixed $value): ?string
    {
        return is_string($value) && trim($value) !== '' ? trim($value) : null;
    }
}

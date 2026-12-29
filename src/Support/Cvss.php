<?php

namespace Dissnik\FilamentHealth\Support;

use Exception;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;

final class Cvss
{
    private int $remaining = 5;

    public static function number(mixed $value): ?float
    {
        return (is_int($value) || is_float($value)) && $value >= 0 && $value <= 10 && round($value, 1) === (float) $value
            ? (float) $value : null;
    }

    /** @param array<array-key, mixed> $advisory */
    public static function score(array $advisory): ?float
    {
        foreach (['cvss', 'cvss_severities.cvss_v3', 'cvss_severities.cvss_v4'] as $key) {
            $entry = data_get($advisory, $key);
            if (! is_array($entry) || ($score = self::number($entry['score'] ?? null)) === null) {
                continue;
            }

            // npm reports an unscored advisory as zero with no vector.
            $vector = $entry['vectorString'] ?? $entry['vector_string'] ?? null;
            if ($score > 0 || (is_string($vector) && str_starts_with($vector, 'CVSS:'))) {
                return $score;
            }
        }

        return null;
    }

    /** @param array<array-key, mixed> $advisory */
    public function dependency(array $advisory, string $link): ?float
    {
        $score = self::score($advisory);
        if ($score !== null || ! preg_match('~\Ahttps://github\.com/(?:([a-zA-Z0-9-]{1,39}/[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,99})/security/)?advisories/(GHSA(?:-[a-zA-Z0-9]{4}){3})/?\z~', $link, $matches)) {
            return $score;
        }

        // Only use the GitHub API. Some repository advisories are absent from its global feed.
        [, $repo, $id] = $matches;
        $path = $repo === '' ? "advisories/$id" : "repos/$repo/security-advisories/$id";
        $key = 'filament-health:cvss:' . $id;

        try {
            $cached = Cache::get($key);
            if ($cached !== null || $this->remaining === 0) {
                return is_array($cached) ? self::number($cached['score'] ?? null) : null;
            }

            $this->remaining--;
            $response = Http::accept('application/vnd.github+json')->withoutRedirecting()->connectTimeout(1)->timeout(2)
                ->get('https://api.github.com/' . $path);
            if ($response->forbidden() || $response->status() === 429 || $response->serverError()) {
                $this->remaining = 0;

                return null;
            }

            $data = $response->json();
            if ($response->ok() && is_array($data) && ($data['ghsa_id'] ?? null) === $id && ! isset($data['withdrawn_at'])) {
                $score = self::score($data);
            }
            // A structured cache value preserves numeric scores across Redis round trips.
            Cache::put($key, ['score' => $score], $score === null ? 3600 : 86400);
        } catch (Exception) {
            // A failed lookup must not change the result of the audit.
            $this->remaining = 0;
        }

        return $score;
    }
}

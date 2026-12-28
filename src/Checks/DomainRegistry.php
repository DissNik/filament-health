<?php

namespace Dissnik\FilamentHealth\Checks;

use CurlHandle;
use DateTimeImmutable;
use GuzzleHttp\Psr7\Uri;
use Illuminate\Http\Client\HttpClientException;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use InvalidArgumentException;

class DomainRegistry
{
    /** @return array{domain: string, checked_at: int, expires_at: int}|null */
    public function registration(): ?array
    {
        try {
            $url = new Uri(config()->string('app.url'));
        } catch (InvalidArgumentException) {
            return null;
        }
        if ($url->getHost() === '') {
            return null;
        }
        $host = rtrim(idn_to_ascii($url->getHost(), IDNA_NONTRANSITIONAL_TO_ASCII) ?: '', '.');
        if (! in_array($url->getScheme(), ['http', 'https'], true) || ! str_contains($host, '.')
            || ! filter_var($host, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME) || filter_var($host, FILTER_VALIDATE_IP)) {
            return null;
        }

        $labels = explode('.', $host);
        $zone = end($labels);
        if (in_array($zone, ['test', 'local', 'localhost', 'invalid', 'example', 'internal'], true)) {
            return null;
        }
        $useWhois = in_array($zone, ['ru', 'su', 'xn--p1ai'], true);
        $domain = $useWhois ? implode('.', array_slice($labels, -2)) : $this->rdapDomain($labels);
        if ($domain === null) {
            return null;
        }

        $key = "health:registration:$domain";
        /** @var array{domain: string, checked_at: int, expires_at: int}|null $cached */
        $cached = Cache::get($key);
        if (($cached['checked_at'] ?? 0) > now()->subDay()->getTimestamp() || ! Cache::add("$key:retry", true, 3600)) {
            return $cached;
        }

        $expiresAt = $useWhois ? $this->paidTill($domain) : $this->rdapExpiration($domain, $zone);
        if ($expiresAt === null) {
            return $cached;
        }

        $registration = ['domain' => $domain, 'checked_at' => now()->getTimestamp(), 'expires_at' => $expiresAt];
        Cache::put($key, $registration, now()->addHours(36));

        return $registration;
    }

    /** @param list<string> $labels */
    private function rdapDomain(array $labels): ?string
    {
        $rules = Cache::remember('health:public-suffixes', now()->addWeek(), $this->suffixRules(...));
        if ($rules === null) {
            return null;
        }

        $suffix = idn_to_utf8(implode('.', $labels), IDNA_NONTRANSITIONAL_TO_UNICODE);
        for ($i = 0; $suffix; $i++) {
            if ($rules['!' . $suffix] ?? false) {
                return implode('.', array_slice($labels, $i));
            }
            $parent = strstr($suffix, '.');
            $public = $rules[$suffix] ?? $rules['*' . $parent] ?? null;
            if ($public !== null) {
                return $public && $i > 0 ? implode('.', array_slice($labels, $i - 1)) : null;
            }
            $suffix = $parent === false ? false : substr($parent, 1);
        }

        return null;
    }

    /** @return array<string, bool>|null */
    private function suffixRules(): ?array
    {
        if (! Cache::add('health:public-suffixes:retry', true, 86400)) {
            return null;
        }

        $list = $this->download('https://publicsuffix.org/list/public_suffix_list.dat', 'text/plain');
        if (! str_contains($list, '// ===BEGIN PRIVATE DOMAINS===') || ! str_contains($list, '// ===END PRIVATE DOMAINS===')) {
            return null;
        }

        $rules = [];
        $public = true;
        foreach (explode("\n", $list) as $line) {
            if (str_starts_with($line, '// ===BEGIN PRIVATE DOMAINS===')) {
                $public = false;
            } elseif (preg_match('~^([^/\s]+)~', $line, $match)) {
                $rules[$match[1]] = $public;
            }
        }

        return $rules;
    }

    private function paidTill(string $domain): ?int
    {
        $response = $this->whois($domain);
        if (! preg_match('/^domain:\h*(\S+)\h*\r?$/mi', $response, $name) || strtolower($name[1]) !== $domain
            || ! preg_match('/^paid-till:\h*([^\r\n]+)/mi', $response, $date)) {
            return null;
        }

        return $this->timestamp(trim($date[1]));
    }

    protected function whois(string $domain): string
    {
        $socket = @stream_socket_client('tcp://whois.tcinet.ru:43', timeout: 3);
        if ($socket === false) {
            return '';
        }

        try {
            stream_set_timeout($socket, 4);
            $query = $domain . "\r\n";
            if (@fwrite($socket, $query) !== strlen($query)) {
                return '';
            }
            $response = @stream_get_contents($socket, 65536);

            return $response !== false && feof($socket) ? $response : '';
        } finally {
            fclose($socket);
        }
    }

    private function rdapExpiration(string $domain, string $zone): ?int
    {
        $server = Cache::remember("health:rdap:$zone", 86400, fn (): ?string => $this->rdapServer($zone));
        if ($server === null) {
            return null;
        }

        $data = $this->json("$server/domain/$domain");
        if (! is_string($data['ldhName'] ?? null) || strtolower($data['ldhName']) !== $domain || ! is_array($data['events'] ?? null)) {
            return null;
        }

        foreach ($data['events'] as $event) {
            if (is_array($event) && ($event['eventAction'] ?? null) === 'expiration' && is_string($event['eventDate'] ?? null)) {
                return $this->timestamp($event['eventDate']);
            }
        }

        return null;
    }

    private function rdapServer(string $zone): ?string
    {
        $services = $this->json('https://data.iana.org/rdap/dns.json')['services'] ?? null;
        if (! is_array($services)) {
            return null;
        }

        foreach ($services as $service) {
            if (! is_array($service) || ! is_array($service[0] ?? null) || ! in_array($zone, $service[0], true) || ! is_array($service[1] ?? null)) {
                continue;
            }
            foreach ($service[1] as $url) {
                if (is_string($url) && preg_match('~^https://[a-z0-9.-]+\.[a-z]{2,63}(?:/[a-z0-9._/-]*)?$~iD', $url)) {
                    return rtrim($url, '/');
                }
            }
        }

        return null;
    }

    /** @return array<array-key, mixed> */
    private function json(string $url): array
    {
        $data = json_decode($this->download($url, 'application/rdap+json, application/json'), true, 32);

        return is_array($data) ? $data : [];
    }

    private function download(string $url, string $accept): string
    {
        if (! defined('CURLOPT_PREREQFUNCTION')) {
            return '';
        }

        try {
            $response = Http::accept($accept)
                ->withoutRedirecting()->connectTimeout(3)->timeout(5)
                ->withOptions([
                    'proxy' => '',
                    'progress' => static fn (int $total, int $received): bool => max($total, $received) > 524288,
                    'curl' => [
                        CURLOPT_PREREQFUNCTION => static fn (CurlHandle $curl, string $ip): int => filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_GLOBAL_RANGE)
                            ? CURL_PREREQFUNC_OK : CURL_PREREQFUNC_ABORT,
                    ],
                ])->get($url);
        } catch (HttpClientException) {
            return '';
        }

        return $response->ok() ? $response->body() : '';
    }

    private function timestamp(string $value): ?int
    {
        if (! preg_match('/^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})$/D', $value)) {
            return null;
        }

        $date = date_create_immutable($value);

        return $date && ! DateTimeImmutable::getLastErrors() && $date->getTimestamp() > 0 ? $date->getTimestamp() : null;
    }
}

<?php

namespace Dissnik\FilamentHealth\Checks;

use InvalidArgumentException;
use Spatie\Health\Checks\Check;
use Spatie\Health\Checks\Result;
use Spatie\Health\Enums\Status;

class SslCertificateCheck extends Check
{
    protected ?string $host = null;

    public function host(string $host): static
    {
        $ascii = idn_to_ascii($host, IDNA_NONTRANSITIONAL_TO_ASCII);
        if (! $ascii || ! filter_var($ascii, FILTER_VALIDATE_DOMAIN, FILTER_FLAG_HOSTNAME)) {
            throw new InvalidArgumentException('Expected an HTTPS hostname without a scheme, port or path.');
        }
        $this->host = $ascii;

        return $this;
    }

    public function run(): Result
    {
        $expires = $this->host === null ? null : $this->certificateExpiration($this->host);
        if ($expires === null) {
            return new Result(Status::from('crashed'), __('filament-spatie-health::checks.ssl_unknown'));
        }
        if ($expires === false) {
            return Result::make()->failed(__('filament-spatie-health::checks.ssl_invalid', ['host' => $this->host]));
        }

        $days = max(0, (int) ceil(($expires - now()->getTimestamp()) / 86400));
        $message = trans_choice('filament-spatie-health::checks.ssl', $days, ['host' => $this->host]);
        $result = Result::make()->meta(['host' => $this->host, 'expires_at' => $expires]);

        return match (true) {
            $days <= 3 => $result->failed($message),
            $days <= 14 => $result->warning($message),
            default => $result->ok($message),
        };
    }

    protected function certificateExpiration(string $host): int | false | null
    {
        if (! function_exists('curl_init') || ! function_exists('openssl_x509_parse')) {
            return null;
        }
        $connection = curl_init('https://' . $host . '/');
        if (! $connection) {
            return null;
        }
        curl_setopt_array($connection, [
            CURLOPT_CONNECT_ONLY => true,
            CURLOPT_CERTINFO => true,
            CURLOPT_CONNECTTIMEOUT => 5,
            CURLOPT_TIMEOUT => 8,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_PROXY => '',
        ]);

        if (curl_exec($connection) === false) {
            return curl_errno($connection) === CURLE_SSL_CACERT ? false : null;
        }

        $pem = curl_getinfo($connection, CURLINFO_CERTINFO)[0]['Cert'] ?? null;
        if (! is_string($pem)) {
            return null;
        }
        $expires = openssl_x509_parse($pem)['validTo_time_t'] ?? null;

        return is_int($expires) ? $expires : null;
    }
}

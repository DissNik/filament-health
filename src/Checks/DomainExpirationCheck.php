<?php

namespace Dissnik\FilamentHealth\Checks;

use Carbon\CarbonImmutable;
use Spatie\Health\Checks\Check;
use Spatie\Health\Checks\Result;

final class DomainExpirationCheck extends Check
{
    protected ?string $displayTimezone = null;

    public function displayTimezone(string $timezone): static
    {
        $this->displayTimezone = $timezone;

        return $this;
    }

    public function run(): Result
    {
        $registration = app(DomainRegistry::class)->registration();
        if ($registration === null) {
            return Result::make()->shortSummary(__('filament-spatie-health::checks.domain_unknown'))->warning();
        }

        $domain = idn_to_utf8($registration['domain'], IDNA_NONTRANSITIONAL_TO_UNICODE) ?: $registration['domain'];
        $expiresAt = $registration['expires_at'];
        $date = CarbonImmutable::createFromTimestamp($expiresAt, $this->displayTimezone ?? date_default_timezone_get())->format('d.m.Y');
        $days = max(0, (int) ceil(($expiresAt - now()->getTimestamp()) / 86400));
        $summary = $days > 0
            ? trans_choice('filament-spatie-health::checks.domain', $days, ['domain' => $domain, 'date' => $date])
            : __('filament-spatie-health::checks.domain_expired', ['domain' => $domain, 'date' => $date]);
        $result = Result::make()->shortSummary($summary)->meta($registration);

        return match (true) {
            $days <= 7 => $result->failed($summary),
            $days <= 30 => $result->warning($summary),
            default => $result->ok(),
        };
    }
}

<?php

namespace Dissnik\FilamentHealth\Support;

use DOMDocument;
use DOMXPath;

/** Only read the site's own advisory header and severity panel, never the description. */
final class AdvisoryPage
{
    private function __construct(
        public readonly ?float $score,
        public readonly ?string $severity,
        public readonly bool $withdrawn,
    ) {}

    public static function parse(string $html, string $url): ?self
    {
        $document = new DOMDocument;
        if ($html === '' || ! $document->loadHTML($html, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING)) {
            return null;
        }

        $xpath = new DOMXPath($document);
        $path = $xpath->evaluate('string(//a[@aria-current="page" and contains(@href, "/advisories/GHSA-")]/@href)');
        if (! is_string($path) || 'https://github.com' . $path !== $url) {
            return null;
        }
        if ($xpath->evaluate('boolean(//*[contains(@class,"Label") and starts-with(normalize-space(.),"Withdrawn")])')) {
            return new self(null, null, true);
        }

        $panel = '//div[contains(@class, "js-repository-advisory-details")][h3[normalize-space(.)="Severity"]]';
        $label = $xpath->evaluate('string(' . $panel . '//span[starts-with(@title,"Severity: ")]/@title)');
        $value = $xpath->evaluate('string(' . $panel . '//*[@data-show-dialog-id="cvss-overall-score-id"]//button//span[@class="Button-label"])');
        $score = is_string($value) && preg_match('/^\d{1,2}(?:\.\d)?$/D', trim($value)) ? Cvss::number((float) $value) : null;

        return new self($score, is_string($label) && $label !== '' ? substr($label, 10) : null, false);
    }
}

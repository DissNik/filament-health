<?php

namespace Dissnik\FilamentHealth\Checks;

use InvalidArgumentException;
use Spatie\Health\Checks\Check;
use Spatie\Health\Checks\Result;
use Spatie\Health\Enums\Status;

class LinuxMemoryCheck extends Check
{
    protected int $warning;

    protected int $critical;

    public function thresholds(int $warning, int $critical): static
    {
        if ($warning < 0 || $warning >= $critical || $critical > 100) {
            throw new InvalidArgumentException('Expected 0 <= warning < critical <= 100.');
        }
        $this->warning = $warning;
        $this->critical = $critical;

        return $this;
    }

    public function run(): Result
    {
        $info = $this->memoryInfo();
        if (! isset($this->warning, $this->critical)
            || ! preg_match('/^MemTotal:\h+(\d+)\h+kB$/m', $info, $total)
            || ! preg_match('/^MemAvailable:\h+(\d+)\h+kB$/m', $info, $available)
            || (int) $total[1] === 0 || (int) $available[1] > (int) $total[1]) {
            return new Result(Status::from('crashed'), __('filament-spatie-health::checks.memory_unknown'));
        }

        $percent = (int) floor(100 * ((int) $total[1] - (int) $available[1]) / (int) $total[1]);
        $message = __('filament-spatie-health::checks.memory', ['percent' => $percent]);
        $result = Result::make()->meta(['memory_used_percentage' => $percent]);

        return match (true) {
            $percent >= $this->critical => $result->failed($message),
            $percent >= $this->warning => $result->warning($message),
            default => $result->ok($message),
        };
    }

    protected function memoryInfo(): string
    {
        return (string) @file_get_contents('/proc/meminfo');
    }
}

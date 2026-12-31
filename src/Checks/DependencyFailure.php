<?php

namespace Dissnik\FilamentHealth\Checks;

use Illuminate\Contracts\Filesystem\FileNotFoundException;
use Illuminate\Process\Exceptions\ProcessTimedOutException;
use Illuminate\Support\Facades\Log;
use Illuminate\Validation\ValidationException;
use JsonException;
use RuntimeException;
use Symfony\Component\Process\Exception\ExceptionInterface as ProcessException;
use Symfony\Component\Process\Exception\ProcessSignaledException;
use Throwable;

final class DependencyFailure extends RuntimeException
{
    /** @param 'process_failed'|'invalid_json'|'invalid_report'|'no_findings_on_error'|'invalid_lock'|'invalid_manifest'|'file_error'|'executable_unavailable'|'stale_metadata' $reason */
    public function __construct(private readonly string $reason, private readonly ?int $exitCode = null)
    {
        parent::__construct($reason);
    }

    /** @param 'ComposerSecurity'|'NpmSecurity'|'ComposerUpdates'|'NpmUpdates' $check */
    public static function log(string $check, Throwable $error, bool $versions = false): void
    {
        // Process and validation exceptions can contain credentials, paths and package names.
        $context = match (true) {
            $error instanceof self => ['reason' => $error->reason, 'exit_code' => $error->exitCode],
            $error instanceof ProcessTimedOutException => ['reason' => 'timeout', 'timeout_seconds' => $error->exceededTimeout()],
            $error instanceof ProcessSignaledException => [
                'reason' => 'signal',
                'signal' => $error->getProcess()->getTermSignal(),
                'exit_code' => $error->getProcess()->getExitCode(),
            ],
            $error instanceof ProcessException => ['reason' => 'process_error'],
            $error instanceof FileNotFoundException => ['reason' => 'file_error'],
            $error instanceof JsonException => ['reason' => 'invalid_json'],
            $error instanceof ValidationException => ['reason' => $versions || str_ends_with($check, 'Updates') ? 'invalid_lock' : 'invalid_report'],
            default => ['reason' => 'unexpected_error'],
        };

        try {
            Log::channel('single')->warning(
                $versions ? 'Dependency versions unavailable.' : 'Dependency health check failed.',
                ['check' => $check] + array_filter($context),
            );
        } catch (Throwable) {
            // An unavailable log must not replace the check result.
        }
    }
}

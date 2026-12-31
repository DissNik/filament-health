<?php

namespace Dissnik\FilamentHealth\Checks;

use Composer\Semver\Semver;
use Illuminate\Contracts\Process\ProcessResult;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Process;
use Illuminate\Support\Facades\Validator;
use Illuminate\Support\Str;
use JsonException;
use Symfony\Component\Process\ExecutableFinder;
use Symfony\Component\Process\PhpExecutableFinder;

/**
 * @phpstan-type LockedPackage array{name: string, version: string}
 * @phpstan-type UpdateReport array{locked: list<array{name: string, version: string, latest: string}>, blocked: list<LockedPackage>}
 */
class DependencyReports
{
    /** @return array<array-key, mixed> */
    public function composer(): array
    {
        return $this->run($this->composerCommand() . ' --no-plugins --no-scripts --no-ansi --no-interaction --no-cache audit --locked --format=json --abandoned=ignore', [0, 1]);
    }

    /** @return UpdateReport */
    public function composerUpdates(): array
    {
        return $this->compatibleUpdates(npm: false);
    }

    /** @return array<array-key, mixed> */
    public function npmAudit(): array
    {
        return $this->run('npm audit --json --package-lock-only --include=dev --include=optional --include=peer --ignore-scripts --registry=https://registry.npmjs.org --fetch-retries=0 --fetch-timeout=15000', [0, 1]);
    }

    /** @return UpdateReport */
    public function npmUpdates(): array
    {
        return $this->compatibleUpdates(npm: true);
    }

    /** @return array<string,string> */
    public function versions(bool $npm): array
    {
        $versions = [];
        foreach ($this->lockedPackages(base_path($npm ? 'package-lock.json' : 'composer.lock'), $npm) as $package) {
            $versions[$package['name']][$package['version']] = true;
        }

        $unique = [];
        foreach ($versions as $name => $releases) {
            if (count($releases) === 1) {
                $unique[$name] = (string) array_key_first($releases);
            }
        }

        return $unique;
    }

    /** @return UpdateReport */
    private function compatibleUpdates(bool $npm): array
    {
        $directory = storage_path('framework/cache/health-updates/' . Str::uuid());
        $manifest = $npm ? 'package.json' : 'composer.json';
        $lock = $npm ? 'package-lock.json' : 'composer.lock';

        try {
            File::makeDirectory($directory, 0700, true);
            foreach ([$manifest, $lock] as $file) {
                if (! File::copy(base_path($file), $directory . '/' . $file)) {
                    throw new DependencyFailure('file_error');
                }
            }
            $current = $this->lockedPackages($directory . '/' . $lock, $npm);
            $command = $npm
                ? 'npm update --package-lock-only --ignore-scripts --include=dev --include=optional --include=peer --no-audit --no-fund --registry=https://registry.npmjs.org --fetch-retries=0 --fetch-timeout=15000'
                : $this->composerCommand() . ' --no-plugins --no-scripts --no-ansi --no-interaction --no-cache --working-dir=' . escapeshellarg($directory) . ' update --no-install --no-audit --no-progress';
            $result = $this->process($command, $npm ? $directory : base_path());
            $blocked = [];
            if (! $npm && $result->exitCode() === 2) {
                $blocked = $this->securityBlockedPackages($result->errorOutput(), $current);
                if ($blocked === []) {
                    throw new DependencyFailure('process_failed', $result->exitCode());
                }
                $remaining = array_keys(array_diff_key($current, $blocked));
                if ($remaining === []) {
                    return ['locked' => [], 'blocked' => array_values($blocked)];
                }

                $result = $this->process($command . ' -- ' . implode(' ', array_map(escapeshellarg(...), $remaining)), base_path());
            }
            if ($result->exitCode() !== 0) {
                throw new DependencyFailure('process_failed', $result->exitCode());
            }
            $resolved = $this->lockedPackages($directory . '/' . $lock, $npm);
            $updates = [];
            foreach ($current as $key => $package) {
                $candidate = $resolved[$key] ?? null;
                if ($candidate !== null && $candidate['name'] === $package['name'] && Semver::satisfies($candidate['version'], '>' . $package['version'])) {
                    $updates[] = [...$package, 'latest' => $candidate['version']];
                }
            }

            return ['locked' => array_values(array_unique($updates, SORT_REGULAR)), 'blocked' => array_values($blocked)];
        } finally {
            File::deleteDirectory($directory);
        }
    }

    /**
     * @param  array<string, LockedPackage>  $current
     * @return array<string, LockedPackage>
     */
    private function securityBlockedPackages(string $error, array $current): array
    {
        preg_match_all('~\bfound ([\w.-]+/[\w.-]+)\[[^\]\r\n]+\] but these were not loaded, because they are affected by security advisories\b~', $error, $matches);

        return array_intersect_key($current, array_flip($matches[1]));
    }

    /** @return array<string, LockedPackage> */
    private function lockedPackages(string $path, bool $npm): array
    {
        $lock = json_decode(File::get($path), true, flags: JSON_THROW_ON_ERROR);
        if (! is_array($lock) || ! is_array($lock['packages'] ?? null) || (! $npm && ! is_array($lock['packages-dev'] ?? null))) {
            throw new DependencyFailure('invalid_lock');
        }
        $rows = $npm ? $lock['packages'] : [...$lock['packages'], ...$lock['packages-dev']];
        if ($npm) {
            unset($rows['']);
        }
        Validator::make(['packages' => array_values($rows)], [
            'packages' => 'present|array',
            'packages.*' => 'array',
            'packages.*.version' => 'required|string',
            'packages.*.name' => $npm ? 'sometimes|required|string' : 'required|string',
        ])->validate();
        /** @var array<array-key, array{version: string, name?: string}> $rows */
        $packages = [];
        foreach ($rows as $key => $package) {
            if ($npm && ! str_starts_with((string) $key, 'node_modules/')) {
                throw new DependencyFailure('invalid_lock');
            }
            $name = $package['name'] ?? Str::afterLast((string) $key, 'node_modules/');
            $packages[$npm ? (string) $key : $name] = ['name' => $name, 'version' => $package['version']];
        }

        return $packages;
    }

    /**
     * @param  list<int>  $acceptedExitCodes
     * @return array<array-key, mixed>
     */
    private function run(string $command, array $acceptedExitCodes): array
    {
        $result = $this->process($command, base_path());

        if (! in_array($result->exitCode(), $acceptedExitCodes, true)) {
            throw new DependencyFailure('process_failed', $result->exitCode());
        }

        try {
            $report = json_decode($result->output(), true, flags: JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            throw new DependencyFailure('invalid_json', $result->exitCode());
        }
        if (! is_array($report) || isset($report['error'])) {
            throw new DependencyFailure('invalid_report', $result->exitCode());
        }
        if ($result->exitCode() !== 0 && empty($report['advisories']) && empty($report['vulnerabilities'])) {
            throw new DependencyFailure('no_findings_on_error', $result->exitCode());
        }

        return $report;
    }

    private function composerCommand(): string
    {
        if (PHP_OS_FAMILY === 'Darwin' && ! app()->isProduction() && (new ExecutableFinder)->find('herd', extraDirs: [dirname(PHP_BINARY)])) {
            return 'PATH=' . escapeshellarg(dirname(PHP_BINARY)) . ':"$PATH" herd composer';
        }

        $php = (new PhpExecutableFinder)->find(false);
        $composer = (new ExecutableFinder)->find('composer', extraDirs: ['/usr/local/bin', '/usr/bin']);
        if ($php === false || $composer === null) {
            throw new DependencyFailure('executable_unavailable');
        }

        return escapeshellarg($php) . ' ' . escapeshellarg($composer);
    }

    private function process(string $command, string $directory): ProcessResult
    {
        $environment = [
            'COMPOSER_HOME' => storage_path('framework/cache/composer-health'),
            'npm_config_cache' => storage_path('framework/cache/npm-health'),
        ];
        if (PHP_OS_FAMILY !== 'Darwin' || app()->isProduction()) {
            $environment['PATH'] = '/usr/local/bin:/usr/bin:/bin:' . (getenv('PATH') ?: '');
        }

        // Replace sh so a timeout stops the command itself, even when sh would wait for a child.
        return Process::path($directory)->timeout(45)->env($environment)
            ->run(PHP_OS_FAMILY === 'Darwin' && ! app()->isProduction()
                ? ['/bin/zsh', '-lc', $command]
                : ['/bin/sh', '-c', 'exec ' . $command]);
    }
}

<?php

namespace Dissnik\FilamentHealth\Checks;

use Composer\Semver\Semver;
use Illuminate\Contracts\Process\ProcessResult;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Process;
use Illuminate\Support\Facades\Validator;
use Illuminate\Support\Str;
use JsonException;
use stdClass;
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
        return $this->audit(npm: false);
    }

    /** @return UpdateReport */
    public function composerUpdates(): array
    {
        return $this->compatibleUpdates(npm: false);
    }

    /** @return array<array-key, mixed> */
    public function npmAudit(): array
    {
        return $this->audit(npm: true);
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

    /** @return array<array-key, mixed> */
    private function audit(bool $npm): array
    {
        $directory = $this->workspace();

        try {
            $this->copyManifests($directory, $npm);
            $command = $npm
                ? 'npm audit --json --package-lock-only --include=dev --include=optional --include=peer --ignore-scripts --registry=https://registry.npmjs.org --fetch-retries=0 --fetch-timeout=15000'
                : $this->composerCommand() . ' --no-plugins --no-scripts --no-ansi --no-interaction'
                    . ' --working-dir=' . escapeshellarg($directory) . ' audit --locked --format=json --abandoned=ignore';

            return $this->auditReport($this->process($command, $directory, $npm));
        } finally {
            File::deleteDirectory($directory);
        }
    }

    /** @return UpdateReport */
    private function compatibleUpdates(bool $npm): array
    {
        $directory = $this->workspace();
        $lock = $npm ? 'package-lock.json' : 'composer.lock';

        try {
            $this->copyManifests($directory, $npm);
            $current = $this->lockedPackages($directory . '/' . $lock, $npm);
            $command = $npm
                ? 'npm update --package-lock-only --ignore-scripts --include=dev --include=optional --include=peer --no-audit --no-fund --registry=https://registry.npmjs.org --fetch-retries=0 --fetch-timeout=15000'
                : $this->composerCommand() . ' --no-plugins --no-scripts --no-ansi --no-interaction'
                    . ' --working-dir=' . escapeshellarg($directory) . ' update --no-install --no-audit --no-progress';
            $result = $this->process($command, $directory, $npm);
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

                $result = $this->process($command . ' -- ' . implode(' ', array_map(escapeshellarg(...), $remaining)), $directory, false);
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

    private function workspace(): string
    {
        $directory = storage_path('framework/cache/health-updates/' . Str::uuid());
        File::makeDirectory($directory, 0700, true);

        return $directory;
    }

    private function copyManifests(string $directory, bool $npm): void
    {
        foreach ($npm ? ['package.json', 'package-lock.json'] : ['composer.json', 'composer.lock'] as $file) {
            if (! File::copy(base_path($file), $directory . '/' . $file)) {
                throw new DependencyFailure('file_error');
            }
        }
        if ($npm) {
            // npm can fetch explicit URLs even when the registry is fixed on the command line.
            foreach (['package.json', 'package-lock.json'] as $name) {
                $data = json_decode(File::get($directory . '/' . $name), true, flags: JSON_THROW_ON_ERROR);
                if (! is_array($data)) {
                    throw new DependencyFailure('invalid_manifest');
                }
                array_walk_recursive($data, function (mixed $value): void {
                    if (is_string($value)) {
                        $this->checkSource($value);
                    }
                });
            }

            return;
        }

        // Preserve empty maps and repository priority. Only the private copy changes.
        $path = $directory . '/composer.json';
        $manifest = json_decode(File::get($path), flags: JSON_THROW_ON_ERROR);
        if (! $manifest instanceof stdClass) {
            throw new DependencyFailure('invalid_manifest');
        }
        $config = $manifest->config ?? new stdClass;
        if (! $config instanceof stdClass) {
            throw new DependencyFailure('invalid_manifest');
        }
        $config->{'use-github-api'} = false;
        $config->{'github-protocols'} = ['https'];
        $manifest->config = $config;
        foreach ((array) ($manifest->repositories ?? []) as $repository) {
            if (! $repository instanceof stdClass || ! is_string($repository->url ?? null)) {
                continue;
            }
            $this->checkSource($repository->url);
            if (in_array($repository->type ?? null, ['vcs', 'github'], true)
                && preg_match('~^(?:(?:https?|git|ssh)://)?(?:git@)?github\.com[/:]~i', $repository->url)) {
                $repository->{'no-api'} = true;
            }
        }
        $json = json_encode($manifest, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        if (File::put($path, $json) !== strlen($json)) {
            throw new DependencyFailure('file_error');
        }
    }

    private function checkSource(string $url): void
    {
        $host = parse_url(trim($url), PHP_URL_HOST);
        if (is_string($host) && strtolower(rtrim($host, '.')) === 'api.github.com') {
            throw new DependencyFailure('invalid_manifest');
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

    /** @return array<array-key, mixed> */
    private function auditReport(ProcessResult $result): array
    {
        if (! in_array($result->exitCode(), [0, 1], true)) {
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

    private function process(string $command, string $directory, bool $npm): ProcessResult
    {
        $environment = [
            'npm_config_userconfig' => '/dev/null',
            'npm_config_globalconfig' => $directory . '/empty.npmrc',
            'npm_config_update_notifier' => 'false',
            'GIT_TERMINAL_PROMPT' => '0',
            'npm_config_cache' => storage_path('framework/cache/npm-health'),
        ];
        if (! $npm) {
            // GitDriver requires a cache. Never share a mirror, even with a resolution retry.
            $cache = $directory . '/cache-' . Str::uuid();
            $environment['COMPOSER_REPOSITORIES'] = false;
            $environment['COMPOSER_HOME'] = $directory . '/home';
            $environment['COMPOSER'] = $directory . '/composer.json';
            $environment['COMPOSER_CACHE_DIR'] = $cache;
            $environment['COMPOSER_CACHE_VCS_DIR'] = $cache . '/vcs';
            $environment['COMPOSER_CACHE_REPO_DIR'] = $cache . '/repo';
            $environment['COMPOSER_CACHE_FILES_DIR'] = $cache . '/files';
        }
        if (PHP_OS_FAMILY !== 'Darwin' || app()->isProduction()) {
            $environment['PATH'] = '/usr/local/bin:/usr/bin:/bin:' . (getenv('PATH') ?: '');
        }

        // Replace sh so a timeout stops the command itself, even when sh would wait for a child.
        $result = Process::path($npm ? $directory : base_path())->timeout(45)->env($environment)
            ->run(PHP_OS_FAMILY === 'Darwin' && ! app()->isProduction()
                ? ['/bin/zsh', '-lc', $command]
                : ['/bin/sh', '-c', 'exec ' . $command]);
        if (! $npm && Str::contains($result->errorOutput(), [
            'package information from this repository may be outdated',
            'package information was loaded from the local cache and may be out of date',
        ])) {
            throw new DependencyFailure('stale_metadata', $result->exitCode());
        }

        return $result;
    }
}

<?php

declare(strict_types=1);

namespace Elyvienne;

class ElyvienneStreamWrapper
{
    /** @var array<string, array{client: DecryptorInterface, rootDir: string}> */
    private static array $mounts = [];

    /** @var resource|null */
    public $context;

    private string $data = '';
    private int $position = 0;

    public static function register(DecryptorInterface $client, string $rootDir, string $scheme = 'elyvienne'): void
    {
        $realRoot = realpath($rootDir);
        if ($realRoot === false || !is_dir($realRoot)) {
            throw new ElyvienneException('INVALID_CONFIG', "Stream wrapper root directory not found: {$rootDir}", 400);
        }

        self::$mounts[$scheme] = [
            'client' => $client,
            'rootDir' => rtrim($realRoot, DIRECTORY_SEPARATOR),
        ];

        if (in_array($scheme, stream_get_wrappers(), true)) {
            stream_wrapper_unregister($scheme);
        }
        if (!stream_wrapper_register($scheme, self::class)) {
            throw new ElyvienneException('INTERNAL', "Failed to register stream wrapper for {$scheme}://", 500);
        }
    }

    public static function unregister(string $scheme = 'elyvienne'): void
    {
        unset(self::$mounts[$scheme]);
        if (in_array($scheme, stream_get_wrappers(), true)) {
            stream_wrapper_unregister($scheme);
        }
    }

    public function stream_open(string $path, string $mode, int $options, ?string &$opened_path): bool
    {
        if (str_contains($mode, 'w') || str_contains($mode, 'a') || str_contains($mode, 'x') || str_contains($mode, '+')) {
            return false;
        }

        $resolved = $this->resolveTarget($path);
        if ($resolved === null) {
            if ($options & STREAM_REPORT_ERRORS) {
                trigger_error("Invalid Elyvienne stream path: {$path}", E_USER_WARNING);
            }
            return false;
        }

        try {
            $this->data = $resolved['client']->decryptFile($resolved['encPath'], $resolved['resourceId']);
            $this->position = 0;
            $opened_path = $path;
            return true;
        } catch (ElyvienneException $e) {
            if ($options & STREAM_REPORT_ERRORS) {
                trigger_error($e->getMessage(), E_USER_WARNING);
            }
            return false;
        }
    }

    public function stream_read(int $count): string
    {
        if ($count <= 0 || $this->position >= strlen($this->data)) {
            return '';
        }
        $chunk = substr($this->data, $this->position, $count);
        $this->position += strlen($chunk);
        return $chunk;
    }

    public function stream_eof(): bool
    {
        return $this->position >= strlen($this->data);
    }

    public function stream_tell(): int
    {
        return $this->position;
    }

    public function stream_seek(int $offset, int $whence = SEEK_SET): bool
    {
        $len = strlen($this->data);
        $newPos = match ($whence) {
            SEEK_SET => $offset,
            SEEK_CUR => $this->position + $offset,
            SEEK_END => $len + $offset,
            default => -1,
        };
        if ($newPos < 0 || $newPos > $len) {
            return false;
        }
        $this->position = $newPos;
        return true;
    }

    /** @return array<int|string, int> */
    public function stream_stat(): array
    {
        $size = strlen($this->data);
        return self::buildStatArray($size, 0100444);
    }

    public function stream_set_option(int $option, int $arg1, int $arg2): bool
    {
        return false;
    }

    /** @return array<int|string, int>|false */
    public function url_stat(string $path, int $flags): array|false
    {
        $resolved = $this->resolveTarget($path);
        if ($resolved === null || !is_file($resolved['encPath'])) {
            return false;
        }
        $size = filesize($resolved['encPath']);
        return self::buildStatArray($size === false ? 0 : $size, 0100444);
    }

    /**
     * @return array{client: DecryptorInterface, encPath: string, resourceId: string}|null
     */
    private function resolveTarget(string $uri): ?array
    {
        $pos = strpos($uri, '://');
        if ($pos === false) {
            return null;
        }
        $scheme = substr($uri, 0, $pos);
        if (!isset(self::$mounts[$scheme])) {
            return null;
        }

        $rawPath = substr($uri, $pos + 3);
        $rawPath = str_replace('\\', '/', $rawPath);
        if ($rawPath === '' || str_contains($rawPath, "\0")) {
            return null;
        }

        $segments = [];
        foreach (explode('/', ltrim($rawPath, '/')) as $seg) {
            if ($seg === '' || $seg === '.') {
                continue;
            }
            if ($seg === '..') {
                return null;
            }
            $segments[] = $seg;
        }
        if ($segments === []) {
            return null;
        }

        $rel = implode('/', $segments);
        $resourceRel = str_ends_with($rel, '.enc') ? substr($rel, 0, -4) : $rel;
        $encRel = str_ends_with($rel, '.enc') ? $rel : $rel . '.enc';

        $mount = self::$mounts[$scheme];
        $encPath = $mount['rootDir'] . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $encRel);

        return [
            'client' => $mount['client'],
            'encPath' => $encPath,
            'resourceId' => '/' . $resourceRel,
        ];
    }

    /** @return array<int|string, int> */
    private static function buildStatArray(int $size, int $mode): array
    {
        $now = time();
        return [
            0 => 0, 'dev' => 0,
            1 => 0, 'ino' => 0,
            2 => $mode, 'mode' => $mode,
            3 => 1, 'nlink' => 1,
            4 => 0, 'uid' => 0,
            5 => 0, 'gid' => 0,
            6 => 0, 'rdev' => 0,
            7 => $size, 'size' => $size,
            8 => $now, 'atime' => $now,
            9 => $now, 'mtime' => $now,
            10 => $now, 'ctime' => $now,
            11 => 4096, 'blksize' => 4096,
            12 => (int) ceil($size / 512), 'blocks' => (int) ceil($size / 512),
        ];
    }
}

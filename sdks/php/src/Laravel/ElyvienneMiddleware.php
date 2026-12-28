<?php

declare(strict_types=1);

namespace Elyvienne\Laravel;

use Closure;
use Elyvienne\DecryptorInterface;
use Elyvienne\ElyvienneException;

class ElyvienneMiddleware
{
    public function __construct(
        private readonly DecryptorInterface $client,
        private readonly string $rootDir,
        private readonly ?string $spaFallback = null,
    ) {
    }

    /**
     * Handle an incoming Laravel/PSR-style HTTP request.
     *
     * @param mixed $request
     * @param Closure $next
     * @return mixed
     */
    public function handle(mixed $request, Closure $next): mixed
    {
        $method = method_exists($request, 'method') ? strtoupper((string) $request->method()) : 'GET';
        if ($method !== 'GET' && $method !== 'HEAD') {
            return $next($request);
        }

        $rawPath = method_exists($request, 'getPathInfo') ? (string) $request->getPathInfo() : '/';
        $normalized = $this->normalizeResourceId($rawPath);
        if ($normalized === null) {
            return response('Invalid path', 400);
        }

        $encPath = $this->resolveEncPath($normalized);
        $targetResourceId = $normalized;

        if ($encPath === null && $this->spaFallback !== null) {
            $fallbackId = $this->normalizeResourceId($this->spaFallback);
            if ($fallbackId !== null) {
                $encPath = $this->resolveEncPath($fallbackId);
                $targetResourceId = $fallbackId;
            }
        }

        if ($encPath === null) {
            return $next($request);
        }

        try {
            $plaintext = $this->client->decryptFile($encPath, $targetResourceId);
            $mime = $this->guessMimeType($targetResourceId);
            return response($method === 'HEAD' ? '' : $plaintext, 200, [
                'Content-Type' => $mime,
                'Content-Length' => (string) strlen($plaintext),
                'Cache-Control' => 'no-store, no-cache, must-revalidate, private',
                'X-Content-Type-Options' => 'nosniff',
            ]);
        } catch (ElyvienneException $e) {
            return response(
                json_encode(['error' => ['code' => $e->errorCode, 'message' => $e->getMessage()]]),
                $e->statusCode,
                ['Content-Type' => 'application/json', 'Cache-Control' => 'no-store']
            );
        }
    }

    private function normalizeResourceId(string $rawPath): ?string
    {
        $clean = str_replace('\\', '/', $rawPath);
        if (str_contains($clean, "\0")) {
            return null;
        }
        $segments = [];
        foreach (explode('/', ltrim($clean, '/')) as $seg) {
            if ($seg === '' || $seg === '.') {
                continue;
            }
            if ($seg === '..') {
                return null;
            }
            $segments[] = $seg;
        }
        if ($segments === []) {
            return '/index.html';
        }
        $joined = implode('/', $segments);
        if (str_ends_with($joined, '.enc')) {
            $joined = substr($joined, 0, -4);
        }
        return '/' . $joined;
    }

    private function resolveEncPath(string $resourceId): ?string
    {
        $root = rtrim($this->rootDir, DIRECTORY_SEPARATOR);
        $rel = ltrim($resourceId, '/');
        $candidate = $root . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $rel) . '.enc';
        if (is_file($candidate)) {
            return $candidate;
        }
        $indexCandidate = $root . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $rel) . DIRECTORY_SEPARATOR . 'index.html.enc';
        return is_file($indexCandidate) ? $indexCandidate : null;
    }

    private function guessMimeType(string $path): string
    {
        $ext = strtolower(pathinfo($path, PATHINFO_EXTENSION));
        return match ($ext) {
            'html', 'htm' => 'text/html; charset=utf-8',
            'css' => 'text/css; charset=utf-8',
            'js', 'mjs' => 'application/javascript; charset=utf-8',
            'json' => 'application/json; charset=utf-8',
            'svg' => 'image/svg+xml',
            'png' => 'image/png',
            'jpg', 'jpeg' => 'image/jpeg',
            'webp' => 'image/webp',
            'woff2' => 'font/woff2',
            'txt' => 'text/plain; charset=utf-8',
            default => 'application/octet-stream',
        };
    }
}

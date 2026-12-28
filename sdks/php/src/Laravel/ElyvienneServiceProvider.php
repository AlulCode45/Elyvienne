<?php

declare(strict_types=1);

namespace Elyvienne\Laravel;

use Elyvienne\ElyvienneClient;
use Elyvienne\ElyvienneStreamWrapper;

/**
 * Laravel ServiceProvider for Elyvienne v2 PHP SDK.
 *
 * Compatible with Illuminate\Support\ServiceProvider when installed in a Laravel app.
 */
class ElyvienneServiceProvider
{
    public function __construct(private readonly object $app)
    {
    }

    public function register(): void
    {
        if (method_exists($this->app, 'singleton')) {
            $this->app->singleton(ElyvienneClient::class, function (): ElyvienneClient {
                $cfg = function_exists('config') ? (array) config('elyvienne', []) : [];
                return new ElyvienneClient(
                    coreUrl: (string) ($cfg['core_url'] ?? getenv('ELYVIENNE_CORE_URL') ?: ''),
                    clientId: (string) ($cfg['client_id'] ?? getenv('ELYVIENNE_CLIENT_ID') ?: ''),
                    agentSigningKeyHex: (string) ($cfg['agent_signing_key_hex'] ?? getenv('ELYVIENNE_AGENT_SIGNING_KEY_HEX') ?: ''),
                    corePublicKeyHex: (string) ($cfg['core_public_key_hex'] ?? getenv('ELYVIENNE_CORE_PUBLIC_KEY_HEX') ?: ''),
                    caCertPath: $cfg['ca_cert_path'] ?? null,
                    clientIdentityPemPath: $cfg['client_identity_pem_path'] ?? null,
                    timeoutMs: (int) ($cfg['timeout_ms'] ?? 5000),
                    cacheTtlSecs: (int) ($cfg['cache_ttl_secs'] ?? 15),
                    cacheCapacity: (int) ($cfg['cache_capacity'] ?? 1024),
                    enableSseRevocation: (bool) ($cfg['enable_sse_revocation'] ?? true),
                );
            });
        }
    }

    public function boot(): void
    {
        $cfg = function_exists('config') ? (array) config('elyvienne', []) : [];
        $rootDir = $cfg['stream_root'] ?? getenv('ELYVIENNE_STREAM_ROOT');
        if (is_string($rootDir) && $rootDir !== '' && is_dir($rootDir) && method_exists($this->app, 'make')) {
            /** @var ElyvienneClient $client */
            $client = $this->app->make(ElyvienneClient::class);
            ElyvienneStreamWrapper::register($client, $rootDir);
        }
    }
}

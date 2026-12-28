# Elyvienne PHP SDK (`elyvienne/elyvienne-php`)

PHP 8.2+ SDK for **Elyvienne v2** using PHP's built-in `ext-ffi` backed by `libelyvienne_ffi` (Rust `SingleFlight`, bounded LRU `AuthCache`, real-time SSE revocation, and zeroizing memory buffers).

## Requirements

- PHP `>= 8.2` with `ext-ffi` enabled (`ffi.enable=true` in `php.ini` or `-d ffi.enable=true` for CLI).
- Compiled `libelyvienne_ffi.so` / `libelyvienne_ffi.dylib` / `elyvienne_ffi.dll` (via `cargo build --release -p elyvienne-ffi`, or set `ELYVIENNE_FFI_LIB=/path/to/lib`).

## Quick Start

```php
<?php

use Elyvienne\ElyvienneClient;
use Elyvienne\ElyvienneStreamWrapper;

$client = new ElyvienneClient(
    coreUrl: 'https://core.example.com:8443',
    clientId: 'my_php_app',
    agentSigningKeyHex: getenv('ELYVIENNE_AGENT_SIGNING_KEY_HEX'),
    corePublicKeyHex: getenv('ELYVIENNE_CORE_PUBLIC_KEY_HEX'),
    caCertPath: '/etc/elyvienne/ca.pem',
    clientIdentityPemPath: '/etc/elyvienne/client.pem',
);

// Direct in-memory decryption
$secret = $client->decryptFile('/var/www/encrypted/config.json.enc', '/config.json');

// Stream wrapper (supports file_get_contents() and require/include in memory)
ElyvienneStreamWrapper::register($client, '/var/www/encrypted');
$config = require 'elyvienne:///config.php';
```

## Laravel Integration

Register `Elyvienne\Laravel\ElyvienneServiceProvider` and attach `Elyvienne\Laravel\ElyvienneMiddleware` to serve encrypted frontend/storage assets directly from memory with `Cache-Control: no-store`.

## Running the E2E Test

```bash
php -d ffi.enable=true sdks/php/tests/e2e_test.php
```

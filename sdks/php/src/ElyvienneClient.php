<?php

declare(strict_types=1);

namespace Elyvienne;

use FFI;

class ElyvienneClient implements DecryptorInterface
{
    private const CDEF = <<<'C'
typedef struct ElyvienneClient ElyvienneClient;

typedef struct {
    uint8_t* data;
    size_t len;
    size_t cap;
} ElyvienneBuffer;

const char* elyvienne_version(void);

int32_t elyvienne_client_new(const char* config_json, ElyvienneClient** out_client);

int32_t elyvienne_decrypt_file(
    const ElyvienneClient* client,
    const char* enc_path,
    const char* expected_resource_id,
    ElyvienneBuffer* out_plaintext
);

int32_t elyvienne_decrypt_bytes(
    const ElyvienneClient* client,
    const uint8_t* enc_data,
    size_t enc_len,
    const char* expected_resource_id,
    ElyvienneBuffer* out_plaintext
);

void elyvienne_cache_clear(const ElyvienneClient* client);

void elyvienne_buffer_free(ElyvienneBuffer buf);

void elyvienne_client_free(ElyvienneClient* client);
C;

    private static ?FFI $ffiInstance = null;
    private FFI $ffi;
    private ?FFI\CData $clientPtr = null;

    public function __construct(
        string $coreUrl,
        string $clientId,
        string $agentSigningKeyHex,
        string $corePublicKeyHex,
        ?string $caCertPath = null,
        ?string $clientIdentityPemPath = null,
        int $timeoutMs = 5000,
        int $cacheTtlSecs = 15,
        int $cacheCapacity = 1024,
        bool $enableSseRevocation = true,
        ?string $storageRoot = null,
        ?string $libraryPath = null,
    ) {
        $this->ffi = self::loadFfi($libraryPath);

        $config = [
            'core_url' => $coreUrl,
            'client_id' => $clientId,
            'agent_signing_key_hex' => $agentSigningKeyHex,
            'core_public_key_hex' => $corePublicKeyHex,
            'timeout_ms' => $timeoutMs,
            'cache_ttl_secs' => $cacheTtlSecs,
            'cache_capacity' => $cacheCapacity,
            'enable_sse_revocation' => $enableSseRevocation,
        ];
        if ($caCertPath !== null) {
            $config['ca_cert_path'] = $caCertPath;
        }
        if ($clientIdentityPemPath !== null) {
            $config['client_identity_pem_path'] = $clientIdentityPemPath;
        }
        if ($storageRoot !== null) {
            $config['storage_root'] = $storageRoot;
        }

        $json = json_encode($config, JSON_THROW_ON_ERROR);
        $outClient = $this->ffi->new('ElyvienneClient*');
        $rc = $this->ffi->elyvienne_client_new($json, FFI::addr($outClient));
        if ($rc !== 0 || FFI::isNull($outClient)) {
            throw ElyvienneException::fromFfiCode((int) $rc, 'elyvienne_client_new');
        }

        $this->clientPtr = $outClient;
    }

    public function __destruct()
    {
        $this->close();
    }

    public static function version(?string $libraryPath = null): string
    {
        $ffi = self::loadFfi($libraryPath);
        return (string) $ffi->elyvienne_version();
    }

    public function decryptFile(string $encPath, ?string $expectedResourceId = null): string
    {
        $this->ensureOpen();
        $buf = $this->ffi->new('ElyvienneBuffer');
        $rc = $this->ffi->elyvienne_decrypt_file(
            $this->clientPtr,
            $encPath,
            $expectedResourceId,
            FFI::addr($buf)
        );
        if ($rc !== 0) {
            throw ElyvienneException::fromFfiCode((int) $rc, $encPath);
        }

        try {
            return $this->copyAndReturnBuffer($buf);
        } finally {
            $this->ffi->elyvienne_buffer_free($buf);
        }
    }

    public function decryptBytes(string $encData, ?string $expectedResourceId = null): string
    {
        $this->ensureOpen();
        $len = strlen($encData);
        $inPtr = null;
        if ($len > 0) {
            $inBuf = $this->ffi->new(sprintf('uint8_t[%d]', $len));
            FFI::memcpy($inBuf, $encData, $len);
            $inPtr = $this->ffi->cast('const uint8_t*', FFI::addr($inBuf[0]));
        }

        $outBuf = $this->ffi->new('ElyvienneBuffer');
        $rc = $this->ffi->elyvienne_decrypt_bytes(
            $this->clientPtr,
            $inPtr,
            $len,
            $expectedResourceId,
            FFI::addr($outBuf)
        );
        if ($rc !== 0) {
            throw ElyvienneException::fromFfiCode((int) $rc, 'decryptBytes');
        }

        try {
            return $this->copyAndReturnBuffer($outBuf);
        } finally {
            $this->ffi->elyvienne_buffer_free($outBuf);
        }
    }

    public function clearCache(): void
    {
        if ($this->clientPtr !== null) {
            $this->ffi->elyvienne_cache_clear($this->clientPtr);
        }
    }

    public function close(): void
    {
        if ($this->clientPtr !== null) {
            $this->ffi->elyvienne_client_free($this->clientPtr);
            $this->clientPtr = null;
        }
    }

    private function ensureOpen(): void
    {
        if ($this->clientPtr === null) {
            throw new ElyvienneException('INTERNAL', 'ElyvienneClient has already been closed', 500);
        }
    }

    private function copyAndReturnBuffer(FFI\CData $buf): string
    {
        $len = (int) $buf->len;
        if ($len === 0 || FFI::isNull($buf->data)) {
            return '';
        }
        return FFI::string($buf->data, $len);
    }

    private static function loadFfi(?string $libraryPath = null): FFI
    {
        if (self::$ffiInstance !== null) {
            return self::$ffiInstance;
        }

        $resolved = self::resolveLibraryPath($libraryPath);
        self::$ffiInstance = FFI::cdef(self::CDEF, $resolved);
        return self::$ffiInstance;
    }

    private static function resolveLibraryPath(?string $libraryPath): string
    {
        if ($libraryPath !== null && $libraryPath !== '') {
            if (!is_file($libraryPath)) {
                throw new ElyvienneException('INVALID_CONFIG', "FFI library not found at: {$libraryPath}", 500);
            }
            return $libraryPath;
        }

        $envPath = getenv('ELYVIENNE_FFI_LIB');
        if ($envPath !== false && $envPath !== '' && is_file($envPath)) {
            return $envPath;
        }

        $libName = match (PHP_OS_FAMILY) {
            'Darwin' => 'libelyvienne_ffi.dylib',
            'Windows' => 'elyvienne_ffi.dll',
            default => 'libelyvienne_ffi.so',
        };

        $repoRoot = dirname(__DIR__, 3);
        $candidates = [
            $repoRoot . DIRECTORY_SEPARATOR . 'target' . DIRECTORY_SEPARATOR . 'release' . DIRECTORY_SEPARATOR . $libName,
            $repoRoot . DIRECTORY_SEPARATOR . 'target' . DIRECTORY_SEPARATOR . 'debug' . DIRECTORY_SEPARATOR . $libName,
            '/usr/local/lib/' . $libName,
            '/usr/lib/' . $libName,
        ];

        foreach ($candidates as $candidate) {
            if (is_file($candidate)) {
                return $candidate;
            }
        }

        throw new ElyvienneException(
            'INVALID_CONFIG',
            "Could not locate {$libName}. Set ELYVIENNE_FFI_LIB or build crates/elyvienne-ffi.",
            500
        );
    }
}

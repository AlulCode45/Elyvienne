<?php

declare(strict_types=1);

namespace Elyvienne;

use RuntimeException;

class ElyvienneException extends RuntimeException
{
    public readonly string $errorCode;
    public readonly int $statusCode;

    public function __construct(string $errorCode, string $message, int $statusCode = 500, ?\Throwable $previous = null)
    {
        parent::__construct(sprintf('%s: %s', $errorCode, $message), $statusCode, $previous);
        $this->errorCode = $errorCode;
        $this->statusCode = $statusCode;
    }

    public static function fromFfiCode(int $code, string $context = ''): self
    {
        [$errorCode, $defaultMsg, $status] = match ($code) {
            -1 => ['NULL_POINTER', 'Null pointer passed to Elyvienne FFI', 400],
            -2 => ['INVALID_UTF8', 'Invalid UTF-8 string passed to Elyvienne FFI', 400],
            -3 => ['INVALID_CONFIG', 'Invalid Elyvienne client configuration', 400],
            -4 => ['FILE_NOT_FOUND', 'Encrypted file not found', 404],
            -5 => ['CLIENT_ID_MISMATCH', 'Encrypted resource belongs to a different client', 403],
            -6 => ['RESOURCE_ID_MISMATCH', 'Encrypted resource metadata does not match expected path', 403],
            -7 => ['AUTHORIZATION_DENIED', 'Core denied decryption authorization', 403],
            -8 => ['CORE_UNAVAILABLE', 'Elyvienne Core server is unavailable', 503],
            -9 => ['DECRYPTION_FAILED', 'Decryption or integrity check failed', 500],
            default => ['INTERNAL', 'Internal Elyvienne FFI error', 500],
        };

        $msg = $context !== '' ? sprintf('%s (%s)', $defaultMsg, $context) : $defaultMsg;
        return new self($errorCode, $msg, $status);
    }
}

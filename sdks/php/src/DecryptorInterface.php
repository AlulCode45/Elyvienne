<?php

declare(strict_types=1);

namespace Elyvienne;

interface DecryptorInterface
{
    public function decryptFile(string $encPath, ?string $expectedResourceId = null): string;

    public function decryptBytes(string $encData, ?string $expectedResourceId = null): string;

    public function clearCache(): void;
}

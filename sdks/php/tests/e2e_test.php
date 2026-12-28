<?php

declare(strict_types=1);

require_once __DIR__ . '/../src/ElyvienneException.php';
require_once __DIR__ . '/../src/DecryptorInterface.php';
require_once __DIR__ . '/../src/ElyvienneClient.php';
require_once __DIR__ . '/../src/ElyvienneStreamWrapper.php';

use Elyvienne\ElyvienneClient;
use Elyvienne\ElyvienneException;
use Elyvienne\ElyvienneStreamWrapper;

function assertTrue(bool $cond, string $msg): void
{
    if (!$cond) {
        fwrite(STDERR, "ASSERTION FAILED: {$msg}\n");
        exit(1);
    }
}

function freePort(): int
{
    $sock = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
    assertTrue($sock !== false, "Failed to allocate free port: {$errstr}");
    $name = stream_socket_get_name($sock, false);
    fclose($sock);
    $parts = explode(':', (string) $name);
    return (int) end($parts);
}

function apiReq(string $url, string $method, array $payload, string $token): array
{
    $ch = curl_init($url);
    assertTrue($ch !== false, 'curl_init failed');
    curl_setopt_array($ch, [
        CURLOPT_CUSTOMREQUEST => $method,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT => 5,
        CURLOPT_HTTPHEADER => [
            'Content-Type: application/json',
            'Authorization: Bearer ' . $token,
        ],
        CURLOPT_POSTFIELDS => json_encode($payload, JSON_THROW_ON_ERROR),
    ]);
    $raw = curl_exec($ch);
    $status = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);
    assertTrue($raw !== false && $status >= 200 && $status < 300, "API {$method} {$url} failed (HTTP {$status}): {$raw}");
    return json_decode((string) $raw, true, 512, JSON_THROW_ON_ERROR);
}

function rmDirRecursive(string $dir): void
{
    if (!is_dir($dir)) {
        return;
    }
    $items = scandir($dir);
    if ($items === false) {
        return;
    }
    foreach ($items as $item) {
        if ($item === '.' || $item === '..') {
            continue;
        }
        $path = $dir . DIRECTORY_SEPARATOR . $item;
        if (is_dir($path)) {
            rmDirRecursive($path);
        } else {
            @unlink($path);
        }
    }
    @rmdir($dir);
}

$repoRoot = dirname(__DIR__, 3);
$cli = $repoRoot . '/target/debug/elyvienne';
$coreBin = $repoRoot . '/target/debug/elyvienne-core';

$masterHex = trim((string) shell_exec(escapeshellarg($cli) . ' keygen --kind master'));
$coreKp = json_decode((string) shell_exec(escapeshellarg($cli) . ' keygen --kind ed25519'), true, 512, JSON_THROW_ON_ERROR);
$agentKp = json_decode((string) shell_exec(escapeshellarg($cli) . ' keygen --kind ed25519'), true, 512, JSON_THROW_ON_ERROR);
$adminToken = 'php-e2e-admin';
$port = freePort();
$coreUrl = "http://127.0.0.1:{$port}";

$tmpDir = sys_get_temp_dir() . '/elyvienne_php_e2e_' . bin2hex(random_bytes(6));
mkdir($tmpDir, 0700, true);

$env = array_merge($_ENV, [
    'PATH' => getenv('PATH') ?: '/usr/bin:/bin',
    'ELYVIENNE_CORE_BIND' => "127.0.0.1:{$port}",
    'ELYVIENNE_DATABASE_URL' => "sqlite://{$tmpDir}/core.db",
    'ELYVIENNE_ALLOW_INSECURE_HTTP' => 'true',
    'ELYVIENNE_MASTER_KEY_HEX' => $masterHex,
    'ELYVIENNE_CORE_SIGNING_KEY_HEX' => $coreKp['secret_hex'],
    'ELYVIENNE_ADMIN_TOKEN' => $adminToken,
]);

$descriptors = [
    0 => ['file', '/dev/null', 'r'],
    1 => ['file', '/dev/null', 'w'],
    2 => ['file', '/dev/null', 'w'],
];
$coreProc = proc_open([$coreBin], $descriptors, $pipes, $repoRoot, $env);
assertTrue(is_resource($coreProc), 'Failed to start elyvienne-core');

try {
    $healthy = false;
    for ($i = 0; $i < 40; $i++) {
        $ch = curl_init("{$coreUrl}/healthz");
        curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 1]);
        curl_exec($ch);
        $code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        if ($code === 200) {
            $healthy = true;
            break;
        }
        usleep(100_000);
    }
    assertTrue($healthy, 'elyvienne-core did not become healthy in time');

    apiReq("{$coreUrl}/api/v1/clients", 'POST', [
        'client_id' => 'php_client',
        'name' => 'PHP App',
        'mtls_cert_sha256' => str_repeat('f', 64),
        'ed25519_public_key' => $agentKp['public_hex'],
    ], $adminToken);

    $srcDir = "{$tmpDir}/src";
    $encDir = "{$tmpDir}/enc";
    mkdir($srcDir, 0700, true);
    file_put_contents("{$srcDir}/secret.txt", 'Hello from Elyvienne PHP SDK!');
    file_put_contents("{$srcDir}/secret_math.php", "<?php\nreturn fn(int \$a, int \$b): int => \$a * \$b;\n");

    $cmd = sprintf(
        '%s encrypt --input %s --output %s --client-id php_client --core-url %s --admin-token %s',
        escapeshellarg($cli),
        escapeshellarg($srcDir),
        escapeshellarg($encDir),
        escapeshellarg($coreUrl),
        escapeshellarg($adminToken)
    );
    exec($cmd, $out, $exitCode);
    assertTrue($exitCode === 0, 'elyvienne encrypt failed');

    // 1. Version check
    $ver = ElyvienneClient::version();
    assertTrue($ver !== '', 'elyvienne_version returned empty string');

    $client = new ElyvienneClient(
        coreUrl: $coreUrl,
        clientId: 'php_client',
        agentSigningKeyHex: $agentKp['secret_hex'],
        corePublicKeyHex: $coreKp['public_hex'],
        cacheTtlSecs: 60,
        enableSseRevocation: true,
    );

    try {
        usleep(120_000);

        // 2. decryptFile & decryptBytes
        $ptFile = $client->decryptFile("{$encDir}/secret.txt.enc", '/secret.txt');
        assertTrue($ptFile === 'Hello from Elyvienne PHP SDK!', 'decryptFile plaintext mismatch');

        $rawEnc = (string) file_get_contents("{$encDir}/secret.txt.enc");
        $ptBytes = $client->decryptBytes($rawEnc, '/secret.txt');
        assertTrue($ptBytes === 'Hello from Elyvienne PHP SDK!', 'decryptBytes plaintext mismatch');

        // 3. elyvienne:// stream wrapper (file_get_contents + require)
        ElyvienneStreamWrapper::register($client, $encDir);
        try {
            $streamText = file_get_contents('elyvienne:///secret.txt');
            assertTrue($streamText === 'Hello from Elyvienne PHP SDK!', 'stream wrapper text mismatch');

            /** @var callable(int, int): int $fn */
            $fn = require 'elyvienne:///secret_math.php';
            assertTrue($fn(6, 7) === 42, 'stream wrapper require() execution failed');
        } finally {
            ElyvienneStreamWrapper::unregister();
        }

        // 4. Anti file-swap check
        $caughtSwap = false;
        try {
            $client->decryptFile("{$encDir}/secret.txt.enc", '/wrong.txt');
        } catch (ElyvienneException $e) {
            $caughtSwap = $e->errorCode === 'RESOURCE_ID_MISMATCH';
        }
        assertTrue($caughtSwap, 'Expected RESOURCE_ID_MISMATCH on wrong resource ID');

        // 5. Suspend client -> SSE clears cache -> fail-closed
        apiReq("{$coreUrl}/api/v1/clients/php_client/status", 'PATCH', ['status' => 'SUSPENDED'], $adminToken);
        usleep(180_000);

        $caughtDenied = false;
        try {
            $client->decryptFile("{$encDir}/secret.txt.enc", '/secret.txt');
        } catch (ElyvienneException $e) {
            $caughtDenied = $e->errorCode === 'AUTHORIZATION_DENIED';
        }
        assertTrue($caughtDenied, 'Expected AUTHORIZATION_DENIED after client suspension');

        echo "PHP SDK E2E tests passed (version={$ver}).\n";
    } finally {
        $client->close();
    }
} finally {
    proc_terminate($coreProc);
    proc_close($coreProc);
    rmDirRecursive($tmpDir);
}

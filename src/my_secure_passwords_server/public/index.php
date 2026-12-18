<?php

declare(strict_types=1);

/**
 * Front controller of the My Secure Passwords sync service.
 *
 * Only this file and .htaccess belong in the public web folder. The code
 * (src/) and config.php live outside it; set MSP_ROOT to their folder when
 * it is not the parent of this one.
 */

use MspServer\Api;
use MspServer\Config;
use MspServer\Database;

// Where src/ and config.php are: MSP_ROOT (environment or web server
// variable, for example SetEnv in .htaccess), else the parent folder.
$root = getenv('MSP_ROOT');
if ($root === false || $root === '') {
    $root = (string) ($_SERVER['MSP_ROOT'] ?? '');
}
if ($root === '') {
    $root = dirname(__DIR__);
}

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('Cache-Control: no-store');
header('Referrer-Policy: no-referrer');
header("Content-Security-Policy: default-src 'none'; frame-ancestors 'none'");
header('X-Frame-Options: DENY');

/** @param array<string, mixed> $body @param array<string, string> $headers */
function respond(int $status, array $body, array $headers = []): never
{
    http_response_code($status);
    foreach ($headers as $name => $value) {
        header($name . ': ' . $value);
    }
    echo json_encode($body, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
    exit;
}

try {
    require $root . '/src/autoload.php';
    $config = Config::load($root);

    $https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || (int) ($_SERVER['SERVER_PORT'] ?? 0) === 443
        || ($config->trustForwardedProto()
            && ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');
    if ($https) {
        header('Strict-Transport-Security: max-age=31536000');
    }

    $ip = (string) ($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0');
    $proxyHeader = $config->clientIpHeader();
    if ($proxyHeader !== null && !empty($_SERVER[$proxyHeader])) {
        $parts = explode(',', (string) $_SERVER[$proxyHeader]);
        $ip = trim(end($parts));
    }

    $max = $config->maxBodyBytes();
    if ((int) ($_SERVER['CONTENT_LENGTH'] ?? 0) > $max) {
        respond(413, ['error' => 'payload_too_large']);
    }
    $body = (string) file_get_contents('php://input', false, null, 0, $max + 1);
    if (strlen($body) > $max) {
        respond(413, ['error' => 'payload_too_large']);
    }

    $path = (string) parse_url(
        (string) ($_SERVER['REQUEST_URI'] ?? '/'),
        PHP_URL_PATH
    );
    $api = new Api($config, Database::connect($config->database()));
    [$status, $data, $headers] = $api->handle(
        (string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'),
        $path,
        (string) ($_SERVER['HTTP_X_MSP_TOKEN'] ?? ''),
        $ip,
        $https,
        $body
    );
    respond($status, $data, $headers);
} catch (Throwable $error) {
    // Details stay in the server log; the client learns nothing.
    error_log('msp: ' . get_class($error) . ': ' . $error->getMessage());
    respond(500, ['error' => 'server_error']);
}

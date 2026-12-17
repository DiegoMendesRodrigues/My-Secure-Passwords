<?php

declare(strict_types=1);

/**
 * Page where the administrator issues an invite code for a new vault.
 *
 * The administrator types the 32-character password; if it is right, a
 * single-use invite code, valid for 48 hours, is shown once to be copied
 * and sent to the user of the application.
 */

use MspServer\Admin;
use MspServer\Config;
use MspServer\Database;
use MspServer\RateLimiter;

$root = getenv('MSP_ROOT');
if ($root === false || $root === '') {
    $root = (string) ($_SERVER['MSP_ROOT'] ?? '');
}
if ($root === '') {
    $root = dirname(__DIR__);
}

header('Content-Type: text/html; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('Cache-Control: no-store');
header('Referrer-Policy: no-referrer');
header('X-Frame-Options: DENY');
header(
    "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline';"
    . " form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
);

/** @param array<string, string> $extra */
function page(int $status, string $content): never
{
    http_response_code($status);
    echo '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
        . '<meta name="viewport" content="width=device-width,initial-scale=1">'
        . '<meta name="robots" content="noindex">'
        . '<title>My Secure Passwords</title><style>'
        . 'body{font:16px/1.5 system-ui,sans-serif;background:#E8F1F2;'
        . 'color:#13293D;margin:0;display:flex;justify-content:center}'
        . 'main{max-width:34rem;width:100%;margin:3rem 1rem;background:#fff;'
        . 'padding:2rem;border-radius:8px;border:1px solid #247BA0}'
        . 'h1{font-size:1.3rem;margin-top:0}'
        . 'input[type=password],code{display:block;width:100%;'
        . 'box-sizing:border-box;padding:.6rem;font:inherit;'
        . 'border:1px solid #247BA0;border-radius:4px}'
        . 'code{font-family:monospace;word-break:break-all;'
        . 'background:#E8F1F2;user-select:all}'
        . 'button{margin-top:1rem;padding:.6rem 1.2rem;border:0;'
        . 'border-radius:4px;background:#006494;color:#fff;font:inherit;'
        . 'cursor:pointer}button:hover{background:#13293D}'
        . '.error{color:#a40000}</style></head><body><main>'
        . $content . '</main></body></html>';
    exit;
}

function e(string $text): string
{
    return htmlspecialchars($text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

try {
    require $root . '/src/autoload.php';
    $config = Config::load($root);

    $https = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || (int) ($_SERVER['SERVER_PORT'] ?? 0) === 443
        || ($config->trustForwardedProto()
            && ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');
    if ($config->requireHttps() && !$https) {
        page(403, '<h1>HTTPS required</h1>');
    }
    if ($https) {
        header('Strict-Transport-Security: max-age=31536000');
    }

    $ip = (string) ($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0');
    $proxyHeader = $config->clientIpHeader();
    if ($proxyHeader !== null && !empty($_SERVER[$proxyHeader])) {
        $parts = explode(',', (string) $_SERVER[$proxyHeader]);
        $ip = trim(end($parts));
    }

    // CSRF: a random value in a cookie that the form must repeat.
    $csrf = (string) ($_COOKIE['msp_csrf'] ?? '');
    if (preg_match('/^[0-9a-f]{32}$/', $csrf) !== 1) {
        $csrf = bin2hex(random_bytes(16));
    }
    setcookie('msp_csrf', $csrf, [
        'path' => $_SERVER['SCRIPT_NAME'] ?? '/',
        'secure' => $https,
        'httponly' => true,
        'samesite' => 'Strict',
    ]);

    $form = static function (string $message) use ($csrf): string {
        return '<h1>New vault</h1>'
            . '<p>Type the administrator password to create an invite code '
            . 'for a new vault. The code is valid for 48 hours and works '
            . 'once.</p>'
            . ($message !== '' ? '<p class="error">' . e($message) . '</p>' : '')
            . '<form method="post" autocomplete="off">'
            . '<input type="hidden" name="csrf" value="' . e($csrf) . '">'
            . '<label for="p">Administrator password</label>'
            . '<input id="p" type="password" name="password" required '
            . 'maxlength="64" autocomplete="off" autofocus>'
            . '<button type="submit">Create invite code</button></form>';
    };

    if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
        page(200, $form(''));
    }

    $sent = (string) ($_POST['csrf'] ?? '');
    if (!hash_equals($csrf, $sent)) {
        page(400, $form('The form expired. Try again.'));
    }

    $db = Database::connect($config->database());
    [$limit, $window] = $config->limit('auth_failures');
    $limiter = new RateLimiter($db);
    $bucket = 'admin:' . $ip;
    $wait = $limiter->retryAfter($bucket, $limit, $window);
    if ($wait > 0) {
        header('Retry-After: ' . $wait);
        page(429, $form('Too many attempts. Try again later.'));
    }

    $admin = new Admin($db);
    $password = (string) ($_POST['password'] ?? '');
    if (!$admin->verify($password)) {
        $limiter->record($bucket, $window);
        page(401, $form('The password is not correct.'));
    }

    $invite = $admin->createInvite();
    page(
        200,
        '<h1>Invite code</h1><p>Copy this code and send it to the user of '
        . 'the application. It is shown only now, works once and is valid '
        . 'until ' . e($invite['expires_at']) . ' UTC (48 hours).</p>'
        . '<code>' . e($invite['code']) . '</code>'
        . '<p>In the application: <i>Use the web service…</i>, check '
        . '<i>Create a new vault on the service</i> and type this code.</p>'
    );
} catch (Throwable $error) {
    error_log('msp: ' . get_class($error) . ': ' . $error->getMessage());
    page(500, '<h1>Server error</h1>');
}

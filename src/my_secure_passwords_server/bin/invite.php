<?php

declare(strict_types=1);

/**
 * Create a single-use invite code for a new vault.
 *
 * Usage: php bin/invite.php [--days=7]
 *
 * The code is shown once; only its SHA-256 is stored. Run it over SSH.
 */

use MspServer\Config;
use MspServer\Database;

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

$root = dirname(__DIR__);
require $root . '/src/autoload.php';

$days = 7;
foreach (array_slice($argv, 1) as $argument) {
    if (preg_match('/^--days=(\d{1,3})$/', $argument, $match) === 1
        && (int) $match[1] >= 1
    ) {
        $days = (int) $match[1];
    } else {
        fwrite(STDERR, "Usage: php bin/invite.php [--days=7]\n");
        exit(2);
    }
}

$db = Database::connect(Config::load($root)->database());
$code = bin2hex(random_bytes(16));
$now = time();
$db->run(
    'INSERT INTO invites (code_hash, created_at, expires_at)'
    . ' VALUES (?, ?, ?)',
    [
        hash('sha256', $code),
        gmdate('Y-m-d H:i:s', $now),
        gmdate('Y-m-d H:i:s', $now + $days * 86400),
    ]
);
echo $code . PHP_EOL;
fwrite(
    STDERR,
    'Valid for ' . $days . ' day(s), single use. It is not stored in clear.'
    . PHP_EOL
);

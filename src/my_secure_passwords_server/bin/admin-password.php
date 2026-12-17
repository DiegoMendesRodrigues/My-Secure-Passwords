<?php

declare(strict_types=1);

/**
 * Set the administrator password used by public/new.php.
 *
 * Usage: php bin/admin-password.php
 *
 * The password is read from the standard input (not from an argument, so
 * it stays out of the shell history): exactly 32 characters with upper
 * case, lower case, digits and special characters. Only a hash is stored.
 */

use MspServer\Admin;
use MspServer\Config;
use MspServer\Database;

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}

$root = dirname(__DIR__);
require $root . '/src/autoload.php';

fwrite(STDERR, 'New administrator password (32 characters): ');
$password = rtrim((string) fgets(STDIN), "\r\n");

try {
    $db = Database::connect(Config::load($root)->database());
    (new Admin($db))->setPassword($password);
} catch (InvalidArgumentException $error) {
    fwrite(STDERR, $error->getMessage() . PHP_EOL);
    exit(2);
}
fwrite(STDERR, 'The administrator password was saved (as a hash).' . PHP_EOL);
